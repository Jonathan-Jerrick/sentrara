"""Against real Postgres and Redis: the dashboard's numbers against a
hand-counted fixture, the organisation pages, who sees customer ids, Zero Data
Retention, the controls map, built-in alerts, the setup checklist and status."""

from __future__ import annotations

import csv
import io
import re
import uuid
import zipfile
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

import httpx
import pytest
from fastapi.routing import APIRoute
from sqlalchemy import select, text

from app.db.models import Application, AuditEvent, DetectorRun, Incident, Role
from app.db.session import session_scope
from app.modules.alerts import service as alerts
from app.modules.customers import service as customers
from app.modules.ledger.writer import append_batch
from app.modules.status import checks as chain_checks
from app.seed import _call
from tests.integration.conftest import application, assign, connect, drain, requires_db
from tests.integration.conftest import owner as sign_up_owner
from tests.integration.test_customer_safety import person
from tests.integration.test_operations import pack
from tests.integration.test_refusals_and_savings import ask, live_app, live_key

pytestmark = [requires_db, pytest.mark.asyncio]

Browser = Callable[..., httpx.AsyncClient]
HIDDEN = "zq-hidden-4417"


async def insert(org: str, app: str, specs: list[dict[str, Any]]) -> None:
    """Calls as the worker writes them. Each spec: at, who, outcome, and overrides."""
    records = []
    for spec in specs:
        record = _call(uuid.UUID(org), uuid.UUID(app), spec["at"], spec["who"], spec["outcome"])
        record.update({k: v for k, v in spec.items() if k not in ("at", "who", "outcome")})
        records.append(record)
    async with session_scope() as db:
        await append_batch(db, uuid.UUID(org), records)


def custom(since: datetime, until: datetime) -> str:
    return f"range=custom&since={since.isoformat()}&until={until.isoformat()}".replace("+", "%2B")


# --------------------------------------------------------------------------
# the dashboard against a hand count
# --------------------------------------------------------------------------


async def test_the_dashboard_matches_a_hand_counted_fixture(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await sign_up_owner(client)
    org = me["organization"]["id"]
    app_a = await application(client, "Support Bot")
    app_b = await application(client, "Collections Bot")
    end = datetime.now(UTC).replace(microsecond=0) - timedelta(hours=1)
    start = end - timedelta(days=1)
    # On a minute boundary, so the two calls 20 seconds apart share a minute.
    t = (start + timedelta(hours=2)).replace(second=0)
    before = start - timedelta(hours=3)

    # Window: 7 live calls across 4 customers; a test call that must not count.
    # Previous window (the day before): 3 calls, 1 customer. Older: 1, ignored.
    await insert(
        org,
        app_a,
        [
            {"at": t, "who": "x1", "outcome": "allowed"},
            {"at": t + timedelta(seconds=20), "who": "x2", "outcome": "allowed"},
            {"at": t + timedelta(minutes=5), "who": "x2", "outcome": "allowed"},
            {"at": t + timedelta(minutes=6), "who": "x1", "outcome": "blocked"},
            {"at": t + timedelta(minutes=7), "who": "x3", "outcome": "blocked"},
            {"at": t + timedelta(minutes=8), "who": "x3", "outcome": "redacted"},
            {"at": t + timedelta(minutes=9), "who": "x9", "outcome": "blocked", "is_test": True},
            {"at": before, "who": "x1", "outcome": "allowed"},
            {"at": before + timedelta(minutes=1), "who": "x1", "outcome": "allowed"},
            {"at": before + timedelta(minutes=2), "who": "x1", "outcome": "blocked"},
            {"at": start - timedelta(days=2), "who": "x1", "outcome": "allowed"},
        ],
    )
    await insert(org, app_b, [{"at": t + timedelta(minutes=10), "who": "y1", "outcome": "allowed"}])

    answered = await client.get(f"/api/v1/dashboard?{custom(start, end)}")
    assert answered.status_code == 200, answered.text
    board = answered.json()
    traffic, outcomes = board["traffic_group"], board["outcomes"]
    assert traffic["calls"] == {"value": 7, "previous": 3}
    assert traffic["active_customers"] == {"value": 4, "previous": 1}
    assert traffic["peak_per_minute"] == {"value": 2, "previous": 1}
    assert {r["application"]: r["calls"] for r in traffic["by_application"]} == {
        "Support Bot": 6,
        "Collections Bot": 1,
    }
    counts = outcomes["counts"]
    assert counts["allowed"] == {"value": 4, "previous": 2}
    assert counts["blocked"] == {"value": 2, "previous": 1}
    assert counts["redacted"] == {"value": 1, "previous": 0}
    assert outcomes["rates"]["blocked"]["value"] == pytest.approx(2 / 7, abs=1e-4)

    # Blocked calls never reach the provider, so they count no tokens and cost
    # nothing: 5 answered at $0.000078, each 40 tokens in and 120 out.
    cost = board["cost"]
    assert cost["usd"]["value"] == pytest.approx(5 * 0.000078)
    assert cost["usd"]["previous"] == pytest.approx(2 * 0.000078)
    assert cost["tokens"]["total"] == {"value": 5 * (40 + 120), "previous": 2 * (40 + 120)}
    assert cost["inr"]["value"] is None

    # Added time is overhead (40 ms on every call); provider time is the rest.
    latency = board["latency"]
    assert latency["added_ms"]["p50"] == 40
    assert latency["added_ms"]["p99"] == 40
    assert latency["provider_ms"]["p50"] == 380
    blocked = board["protection"]["customers_most_blocked"]
    assert blocked == [{"customer_id": "x1", "blocks": 1}, {"customer_id": "x3", "blocks": 1}]
    assert sum(b["calls"] for b in board["series"]) == 7
    assert sum(b["blocked"] for b in board["series"]) == 2
    assert board["window"]["bucket"] == "hour"

    one = (
        await client.get(f"/api/v1/dashboard?{custom(start, end)}&application_id={app_b}")
    ).json()
    assert one["traffic_group"]["calls"] == {"value": 1, "previous": 0}

    # The rate converts; the dollar figure stays the source.
    rate = await client.put(
        "/api/v1/organization/rupee-rate", json={"inr_per_usd": "84.5", "as_of": "2026-11-20"}
    )
    assert rate.status_code == 200, rate.text
    inr = (await client.get(f"/api/v1/dashboard?{custom(start, end)}")).json()["cost"]["inr"]
    assert inr["rate"] == 84.5
    assert inr["as_of"] == "2026-11-20"
    assert inr["value"] == pytest.approx(round(5 * 0.000078 * 84.5, 2))

    # Support sees its assigned application only, on organisation pages too.
    support = await person(org, new_browser, Role.SUPPORT_AGENT, "agent-d")
    await assign(client, "agent-d", app_b)
    theirs = (await support.get(f"/api/v1/dashboard?{custom(start, end)}")).json()
    assert theirs["traffic_group"]["calls"]["value"] == 1
    assert (await support.get(f"/api/v1/dashboard?application_id={app_a}")).status_code == 404
    rows = (await support.get("/api/v1/activity")).json()["items"]
    assert {r["application_id"] for r in rows} == {app_b}

    # A Viewer gets the same counts with pseudonyms in place of ids.
    viewer = await person(org, new_browser, Role.VIEWER, "view-d")
    seen = (await viewer.get(f"/api/v1/dashboard?{custom(start, end)}")).json()
    assert seen["customers_shown"] is False
    assert seen["traffic_group"]["calls"]["value"] == 7
    labels = [r["customer_id"] for r in seen["protection"]["customers_most_blocked"]]
    assert len(labels) == 2
    assert all(re.fullmatch(r"customer-[0-9a-f]{10}", x) for x in labels)


async def test_a_custom_range_is_checked(client: httpx.AsyncClient, clean_db: None) -> None:
    await sign_up_owner(client)
    now = datetime.now(UTC)
    assert (await client.get("/api/v1/dashboard?range=custom")).status_code == 400
    backwards = await client.get(f"/api/v1/dashboard?{custom(now, now - timedelta(days=1))}")
    assert backwards.status_code == 400
    too_long = await client.get(f"/api/v1/dashboard?{custom(now - timedelta(days=500), now)}")
    assert too_long.status_code == 400
    assert (await client.get("/api/v1/dashboard?range=90d")).status_code == 422


# --------------------------------------------------------------------------
# no customer id for a role without customer lookup
# --------------------------------------------------------------------------


def _get_paths(app: Any, fill: dict[str, str]) -> list[str]:
    paths = []
    for route in app.routes:
        if not isinstance(route, APIRoute) or "GET" not in route.methods:
            continue
        if not route.path_format.startswith("/api/v1/"):
            continue
        names = re.findall(r"{(\w+)}", route.path_format)
        if any(n not in fill for n in names):
            continue
        paths.append(route.path_format.format(**{n: fill[n] for n in names}))
    return paths


async def test_viewer_and_developer_never_receive_a_customer_id(
    app: Any,
    client: httpx.AsyncClient,
    clean_db: None,
    new_browser: Browser,
    mock_provider: None,
) -> None:
    me = await sign_up_owner(client)
    org = me["organization"]["id"]
    app_id = await live_app(client)
    key = await live_key(client, app_id)
    for _ in range(3):
        assert (await ask(client, key, customer=HIDDEN)).status_code == 200
    await drain()
    now = datetime.now(UTC)
    await insert(
        org,
        app_id,
        [{"at": now - timedelta(minutes=m), "who": HIDDEN, "outcome": "blocked"} for m in (2, 3)],
    )
    call_id = (await client.get(f"/api/v1/applications/{app_id}/calls")).json()["items"][0][
        "call_id"
    ]
    customer_id = (await client.get(f"/api/v1/applications/{app_id}/customers")).json()["items"][0][
        "id"
    ]
    members = (await client.get("/api/v1/members")).json()
    fill = {
        "application_id": app_id,
        "call_id": call_id,
        "customer_id": customer_id,
        "member_id": members[0]["id"],
        "policy_id": str(uuid.uuid4()),
        "item_id": str(uuid.uuid4()),
        "incident_id": str(uuid.uuid4()),
        "endpoint_id": str(uuid.uuid4()),
        "export_id": str(uuid.uuid4()),
    }
    extra = [
        "/api/v1/dashboard?range=30d",
        f"/api/v1/dashboard?range=24h&application_id={app_id}",
        "/api/v1/usage?range=30d",
        "/api/v1/activity?limit=100",
        f"/api/v1/applications/{app_id}/metrics?days=30",
        f"/api/v1/applications/{app_id}/calls?limit=100",
        "/api/v1/reports/monthly?month=" + (now + timedelta(hours=5, minutes=30)).strftime("%Y-%m"),
    ]
    paths = _get_paths(app, fill) + extra

    # The Owner's crawl finds the id, so the check below is not vacuous.
    found = [p for p in paths if HIDDEN in (await client.get(p)).text]
    assert any("dashboard" in p for p in found)
    assert any("/calls" in p for p in found)

    for role in (Role.VIEWER, Role.DEVELOPER):
        http = await person(org, new_browser, role, f"crawl-{role.value[:6]}")
        leaked = []
        for path in paths:
            answered = await http.get(path)
            assert answered.status_code < 500, (role, path, answered.status_code)
            if HIDDEN in answered.text:
                leaked.append(path)
        assert leaked == [], (role, leaked)
        filtered = await http.get(f"/api/v1/activity?customer={HIDDEN}")
        assert filtered.status_code == 403

    viewer = await person(org, new_browser, Role.VIEWER, "crawl-pack")
    archive = await pack(viewer, now - timedelta(days=1), now + timedelta(minutes=1))
    for name in archive.namelist():
        content = archive.read(name)
        if name.endswith(".zip"):
            inner = zipfile.ZipFile(io.BytesIO(content))
            content = b"".join(inner.read(n) for n in inner.namelist())
        assert HIDDEN.encode() not in content, name


# --------------------------------------------------------------------------
# organisation pages
# --------------------------------------------------------------------------


async def test_customers_rank_by_blocks_spend_and_risk(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await sign_up_owner(client)
    org = me["organization"]["id"]
    app_id = await application(client)
    now = datetime.now(UTC)
    specs: list[dict[str, Any]] = [
        {"at": now - timedelta(minutes=i + 1), "who": "spender", "outcome": "allowed"}
        for i in range(4)
    ]
    specs += [
        {"at": now - timedelta(minutes=10 + i), "who": "blocked-a-lot", "outcome": "blocked"}
        for i in range(3)
    ]
    specs.append({"at": now - timedelta(minutes=20), "who": "quiet", "outcome": "allowed"})
    specs.append(
        {"at": now - timedelta(minutes=30), "who": "risky", "outcome": "flagged", "risk_score": 0.9}
    )
    await insert(org, app_id, specs)
    async with session_scope() as db:
        row = await db.get(Application, uuid.UUID(app_id))
    assert row is not None
    for who in {str(s["who"]) for s in specs}:
        await customers.resolve(row, who, consent=False)

    async def ranked(sort: str) -> list[str]:
        page = (await client.get(f"/api/v1/applications/{app_id}/customers?sort={sort}")).json()
        return [c["external_id"] for c in page["items"]]

    assert (await ranked("blocks"))[0] == "blocked-a-lot"
    assert (await ranked("spend"))[0] == "spender"
    assert (await ranked("risk"))[0] == "risky"
    items = (await client.get(f"/api/v1/applications/{app_id}/customers?sort=blocks")).json()
    top = items["items"][0]
    assert top["blocks_30d"] == 3
    assert top["spend_30d"] == 0
    bad = await client.get(f"/api/v1/applications/{app_id}/customers?sort=name")
    assert bad.status_code == 422


async def test_activity_pages_with_a_cursor_and_filters(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await sign_up_owner(client)
    org = me["organization"]["id"]
    app_id = await application(client)
    now = datetime.now(UTC)
    await insert(
        org,
        app_id,
        [
            {"at": now - timedelta(minutes=i + 1), "who": f"c{i}", "outcome": o}
            for i, o in enumerate(["allowed", "blocked", "allowed", "redacted", "allowed"])
        ],
    )
    first = (await client.get("/api/v1/activity?limit=2")).json()
    assert [r["customer_id"] for r in first["items"]] == ["c0", "c1"]
    assert first["next"]
    second = (await client.get(f"/api/v1/activity?limit=2&before={first['next']}")).json()
    assert [r["customer_id"] for r in second["items"]] == ["c2", "c3"]
    third = (await client.get(f"/api/v1/activity?limit=2&before={second['next']}")).json()
    assert [r["customer_id"] for r in third["items"]] == ["c4"]
    assert third["next"] is None
    blocked = (await client.get("/api/v1/activity?outcome=blocked")).json()["items"]
    assert [r["customer_id"] for r in blocked] == ["c1"]
    one = (await client.get("/api/v1/activity?customer=c3")).json()["items"]
    assert [r["outcome"] for r in one] == ["redacted"]
    assert (await client.get("/api/v1/activity?before=not-a-cursor")).status_code == 400


async def test_a_detector_is_silent_against_its_own_history_and_never_ran_has_no_latency(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await sign_up_owner(client)
    org = uuid.UUID(me["organization"]["id"])
    app_id = uuid.UUID(await application(client))
    now = datetime.now(UTC)

    def run(at: datetime, detector: str, fired: bool, **kw: Any) -> DetectorRun:
        return DetectorRun(
            organization_id=org,
            application_id=app_id,
            call_id=uuid.uuid4(),
            at=at,
            detector=detector,
            version="t",
            side="prompt",
            latency_ms=Decimal("5"),
            score=Decimal("0.9") if fired else Decimal("0"),
            signals=1 if fired else 0,
            **kw,
        )

    async with session_scope() as db:
        # 20 days ago it fired on 10 of 100 runs; in the last 7 days, 0 of 50:
        # 5 expected, none seen.
        for i in range(100):
            db.add(run(now - timedelta(days=20, minutes=i), "injection", i < 10))
        for i in range(50):
            db.add(run(now - timedelta(hours=1, minutes=i), "injection", False))
        # Half its runs failed: down.
        for i in range(10):
            db.add(run(now - timedelta(minutes=i + 1), "toxicity", False, degraded=i < 5,
                       reason="model error" if i < 5 else None))  # fmt: skip
        # Ran a month ago only: in the window it has no runs and no latency.
        db.add(run(now - timedelta(days=9), "topic", False))

    report = (await client.get("/api/v1/detectors?range=7d")).json()["detectors"]
    by = {(r["detector"], r["side"]): r for r in report}
    assert by[("injection", "prompt")]["status"] == "silent"
    assert by[("injection", "prompt")]["expected_fires"] == pytest.approx(5.0)
    assert by[("toxicity", "prompt")]["status"] == "down"
    never = by[("topic", "prompt")]
    assert never["status"] == "no runs"
    assert never["latency_ms"] == {"p50": None, "p95": None}


async def test_the_setup_checklist_follows_real_state_and_its_test_call_uses_the_mock(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await sign_up_owner(client)
    steps = (await client.get("/api/v1/setup")).json()
    assert [s["done"] for s in steps["steps"]] == [False] * 5
    assert not steps["done"]
    app_id = await application(client)
    await connect(client, app_id)
    sent = await client.post(f"/api/v1/applications/{app_id}/test-call")
    assert sent.status_code == 200, sent.text
    assert sent.json()["status"] == 200
    await drain()
    steps = {s["key"]: s["done"] for s in (await client.get("/api/v1/setup")).json()["steps"]}
    assert steps == {
        "application": True,
        "provider": True,
        "test_call": True,
        "policy": False,
        "team": False,
    }
    keys = (await client.get(f"/api/v1/applications/{app_id}/keys")).json()
    (test_key,) = [k for k in keys if k["id"] == sent.json()["key_id"]]
    assert test_key["revoked_at"] is not None
    assert test_key["mode"] == "test"
    # Test calls stay out of the dashboard.
    board = (await client.get("/api/v1/dashboard?range=24h")).json()
    assert board["traffic_group"]["calls"]["value"] == 0
    async with session_scope() as db:
        actions = set((await db.execute(select(AuditEvent.action))).scalars())
    assert "setup.test_call" in actions


async def test_status_shows_each_part_and_the_public_word_carries_nothing_else(
    app: Any, client: httpx.AsyncClient, clean_db: None, new_browser: Browser
) -> None:
    me = await sign_up_owner(client)
    await chain_checks.run_once()
    viewer = await person(me["organization"]["id"], new_browser, Role.VIEWER, "status-v")
    state = (await viewer.get("/api/v1/status")).json()
    assert state["postgres"]["status"] == "up"
    assert state["redis"]["status"] == "up"
    assert {"ledger", "audit"} <= set(state["chains"])
    assert all(c["valid"] for c in state["chains"].values())
    assert {d["detector"] for d in state["detectors"]}
    async with new_browser() as anonymous:
        public = await anonymous.get("/status")
        assert public.status_code in (200, 503)
        assert set(public.json()) == {"status"}
        assert public.headers["cache-control"] == "no-store"
        assert (await anonymous.get("/api/v1/status")).status_code == 401


# --------------------------------------------------------------------------
# Zero Data Retention, the controls map and the built-in alerts
# --------------------------------------------------------------------------


async def test_zero_data_retention_is_recorded_audited_cleared_and_stated_in_the_pack(
    client: httpx.AsyncClient, clean_db: None, new_browser: Browser, mock_provider: None
) -> None:
    me = await sign_up_owner(client)
    org = me["organization"]["id"]
    app_id = await live_app(client)
    url = f"/api/v1/applications/{app_id}/provider"
    connection = (await client.get(url)).json()["connection"]
    assert "30 days" in connection["processing_note"]
    assert "13(iv)" in connection["processing_note"]
    assert connection["zero_data_retention"] is False

    developer = await person(org, new_browser, Role.DEVELOPER, "dev-z")
    confirmed = {"zero_data_retention": True, "key_revision": connection["key_revision"]}
    refused = await developer.put(f"{url}/zero-data-retention", json=confirmed)
    assert refused.status_code == 403
    admin = await person(org, new_browser, Role.ADMIN, "admin-z")
    done = await admin.put(f"{url}/zero-data-retention", json=confirmed)
    assert done.status_code == 200
    assert done.json()["zero_data_retention"] is True
    assert done.json()["zdr_confirmed_at"]
    events = (await client.get("/api/v1/audit?action=provider.zero_data_retention")).json()
    assert events["items"][0]["after"]["zero_data_retention"] is True

    now = datetime.now(UTC)
    archive = await pack(client, now - timedelta(days=1), now + timedelta(minutes=1))
    html = archive.read("report.html").decode()
    assert "Zero Data Retention recorded as on" in html
    rows = list(csv.DictReader(io.StringIO(archive.read("controls.csv").decode())))
    location = [r for r in rows if r["control"] == "Data stored in India"]
    assert location
    assert "exception" in location[0]["what"]
    assert "Zero Data Retention recorded as on" in location[0]["what"]

    # A new key may be another account's: the confirmation goes with the old key,
    # and a confirmation made for the old key is refused for the new one.
    await connect(client, app_id)
    replaced = (await client.get(url)).json()["connection"]
    assert replaced["zero_data_retention"] is False
    assert replaced["key_revision"] != connection["key_revision"]
    stale = await admin.put(f"{url}/zero-data-retention", json=confirmed)
    assert stale.status_code == 409
    assert (await client.get(url)).json()["connection"]["zero_data_retention"] is False
    archive = await pack(client, now - timedelta(days=1), now + timedelta(minutes=1))
    assert "Zero Data Retention not recorded as on" in archive.read("report.html").decode()


async def test_the_controls_map_cites_the_confirmed_references(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    await sign_up_owner(client)
    body = (await client.get("/api/v1/reports/controls")).json()
    rows = body["mappings"]
    assert {r["status"] for r in rows} == {"cited"}
    refs = " | ".join(f"{r['framework']}: {r['reference']}" for r in rows)
    for section in ("6(4)", "8(1)", "8(4)", "8(5)", "8(6)", "8(7)", "8(10)", "11,", "12,", "13,"):
        assert f"Section {section}" in refs, section
    rbi = [r for r in rows if r["framework"].startswith("Reserve Bank of India")]
    assert all("(8 May 2025)" in r["framework"] for r in rbi)
    assert {r["reference"].split(",")[0] for r in rbi} == {
        "Paragraph 11",
        "Paragraph 12(i)",
        "Paragraph 13(iv)",
        "Paragraph 15",
    }
    consent = [r for r in rbi if r["reference"].startswith("Paragraph 12(i)")]
    assert {r["control"] for r in consent} >= {"Consent for training use"}
    ledger = [r for r in rows if "ledger" in r["control"].lower()]
    assert ledger
    assert all(not r["framework"].startswith("Reserve Bank") for r in ledger)
    assert "not legal advice" in body["disclaimer"]


async def test_built_in_alerts_cover_degraded_detectors_coverage_and_partial_checks(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    me = await sign_up_owner(client)
    org = me["organization"]["id"]
    app_id = await application(client)
    await alerts.run_once()
    names = {r["name"] for r in (await client.get("/api/v1/alerts/rules")).json()}
    built = {spec["built_in"]: spec for spec in alerts.BUILT_INS}
    assert set(built) == {
        "recording_unavailable",
        "default_partition",
        "detector_down",
        "coverage_low",
        "partially_checked_high",
        "record_backlog",
        "worker_down",
        "gateway_restarted",
    }
    assert {spec["name"] for spec in built.values()} <= names
    now = datetime.now(UTC)
    # 24 answered calls in the last 15 minutes at 50% coverage, all partly checked.
    specs = []
    for i in range(24):
        spec: dict[str, Any] = {"at": now - timedelta(minutes=1, seconds=i), "who": f"c{i}",
                                "outcome": "allowed"}  # fmt: skip
        specs.append(spec)
    await insert(org, app_id, specs)
    async with session_scope() as db:
        await db.execute(
            text(
                "UPDATE ledger.call_records SET signals = signals "
                '|| \'{"coverage": 0.5, "partially_checked": true}\'::jsonb '
                "WHERE organization_id = :o"
            ),
            {"o": uuid.UUID(org)},
        )
    await alerts.run_once()
    async with session_scope() as db:
        fired = {i.title: i.severity for i in (await db.execute(select(Incident))).scalars()}
    assert fired.get(built["coverage_low"]["name"]) == "warning"
    assert fired.get(built["partially_checked_high"]["name"]) == "warning"
