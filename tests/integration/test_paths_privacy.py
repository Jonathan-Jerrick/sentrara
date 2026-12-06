"""Data requests in every state, from the company's app (its key) and from the
Privacy page (its members): who may open, decide and fetch, and what a refused
request leaves unchanged."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import select, update

from app.db.models import AuditEvent, DataRequest, EndUser, Member, MemberSession, Role
from app.db.session import session_scope
from app.modules.privacy import keys, retention
from tests.integration.conftest import mint, requires_db
from tests.integration.conftest import owner as sign_up_owner
from tests.integration.test_customer_safety import person
from tests.integration.test_refusals_and_savings import ask, live_app, live_key

pytestmark = [requires_db, pytest.mark.asyncio]

Browser = Callable[..., httpx.AsyncClient]
CUSTOMER = "cust-dr"


class Setup:
    def __init__(self, me: dict[str, Any], app_id: str, key: str) -> None:
        self.me, self.app_id, self.key = me, app_id, key
        self.auth = {"authorization": f"Bearer {key}"}

    @property
    def organization(self) -> str:
        return str(self.me["organization"]["id"])

    def path(self, customer: str = CUSTOMER, suffix: str = "") -> str:
        return f"/v1/customers/{customer}/data-requests{suffix}"


async def seen(client: httpx.AsyncClient) -> Setup:
    """A live application whose customer has made one call, so they exist."""
    me = await sign_up_owner(client)
    app_id = await live_app(client)
    key = await live_key(client, app_id)
    assert (await ask(client, key, customer=CUSTOMER)).status_code == 200
    return Setup(me, app_id, key)


async def opened(client: httpx.AsyncClient, at: Setup, kind: str) -> str:
    made = await client.post(at.path(), headers=at.auth, json={"type": kind})
    assert made.status_code == 201, made.text
    return str(made.json()["id"])


async def stored(request_id: str) -> DataRequest:
    async with session_scope() as db:
        found = await db.get(DataRequest, uuid.UUID(request_id))
    assert found is not None
    return found


async def audited(action: str) -> list[AuditEvent]:
    async with session_scope() as db:
        return list(
            (await db.execute(select(AuditEvent).where(AuditEvent.action == action))).scalars()
        )


async def stale(username: str) -> None:
    """The member's last two-factor code was entered eleven minutes ago."""
    async with session_scope() as db:
        member = (
            await db.execute(select(Member.id).where(Member.username == username))
        ).scalar_one()
        await db.execute(
            update(MemberSession)
            .where(MemberSession.member_id == member)
            .values(stepped_up_at=datetime.now(UTC) - timedelta(minutes=11))
        )


async def officer(at: Setup, browser: Browser) -> httpx.AsyncClient:
    return await person(at.organization, browser, Role.PRIVACY_OFFICER, "priv-dr")


# --------------------------------------------------------------------------
# the company's app, with its key
# --------------------------------------------------------------------------


async def test_a_test_key_can_neither_open_nor_read_a_data_request(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    at = await seen(client)
    request = await opened(client, at, "access")
    test_key = (await mint(client, at.app_id, mode="test"))["api_key"]
    auth = {"authorization": f"Bearer {test_key}"}
    for refused in (
        await client.post(at.path(), headers=auth, json={"type": "access"}),
        await client.get(at.path(suffix=f"/{request}"), headers=auth),
        await client.get(at.path(suffix=f"/{request}/report"), headers=auth),
    ):
        assert refused.status_code == 403
    assert len(await audited("data_request.opened")) == 1


async def test_a_customer_this_application_never_saw_is_not_found(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    at = await seen(client)
    missing = await client.post(at.path("nobody"), headers=at.auth, json={"type": "erasure"})
    assert missing.status_code == 404
    assert await audited("data_request.opened") == []


async def test_a_second_open_request_of_a_kind_is_refused_but_consent_can_be_withdrawn_again(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    at = await seen(client)
    await opened(client, at, "access")
    again = await client.post(at.path(), headers=at.auth, json={"type": "access"})
    assert again.status_code == 409
    await opened(client, at, "erasure")

    first = await opened(client, at, "withdraw_consent")
    second = await opened(client, at, "withdraw_consent")
    assert first != second
    withdrawn = await audited("data_request.consent_withdrawn")
    assert [e.after["by"] for e in withdrawn if e.after] == ["application", "application"]
    async with session_scope() as db:
        customer = (
            await db.execute(select(EndUser).where(EndUser.external_id == CUSTOMER))
        ).scalar_one()
    assert customer.consent_withdrawn_at is not None


async def test_a_request_is_only_found_under_its_own_customer(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    at = await seen(client)
    request = await opened(client, at, "access")
    status = await client.get(at.path(suffix=f"/{request}"), headers=at.auth)
    assert status.status_code == 200
    assert status.json()["status"] == "pending"
    assert status.json()["report_ready"] is False

    assert (
        await client.get(at.path("someone-else", f"/{request}"), headers=at.auth)
    ).status_code == 404
    assert (
        await client.get(at.path(suffix=f"/{uuid.uuid4()}"), headers=at.auth)
    ).status_code == 404


async def test_another_applications_key_cannot_see_the_request(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    at = await seen(client)
    request = await opened(client, at, "access")
    sibling = await live_app(client, "Sibling")
    their_key = await live_key(client, sibling)
    found = await client.get(
        at.path(suffix=f"/{request}"), headers={"authorization": f"Bearer {their_key}"}
    )
    assert found.status_code == 404


async def test_only_an_access_request_has_a_report(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    at = await seen(client)
    request = await opened(client, at, "erasure")
    report = await client.get(at.path(suffix=f"/{request}/report"), headers=at.auth)
    assert report.status_code == 404
    assert "access request" in report.json()["error"]["message"]


async def test_a_rejected_access_request_has_no_report_to_fetch(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, new_browser: Browser
) -> None:
    at = await seen(client)
    request = await opened(client, at, "access")
    privacy = await officer(at, new_browser)
    rejected = await privacy.post(
        f"/api/v1/privacy/requests/{request}/reject", json={"reason": "identity_not_verified"}
    )
    assert rejected.status_code == 200, rejected.text
    assert rejected.json()["decided_by"] == "priv-dr"
    report = await client.get(at.path(suffix=f"/{request}/report"), headers=at.auth)
    assert report.status_code == 410
    assert (await stored(request)).status == "rejected"


async def test_a_report_past_its_expiry_is_gone_and_retention_closes_the_request(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, new_browser: Browser
) -> None:
    at = await seen(client)
    request = await opened(client, at, "access")
    privacy = await officer(at, new_browser)
    approved = await privacy.post(
        f"/api/v1/privacy/requests/{request}/approve", json={"reason": "identity_verified"}
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["report_expires_at"] is not None
    async with session_scope() as db:
        await db.execute(
            update(DataRequest)
            .where(DataRequest.id == uuid.UUID(request))
            .values(report_expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )

    report = await client.get(at.path(suffix=f"/{request}/report"), headers=at.auth)
    assert report.status_code == 410
    assert "no longer be opened" in report.json()["error"]["message"]
    (fetched,) = await audited("data_request.report_fetched")
    assert fetched.after == {"delivered": False}
    # The fetch leaves the row to retention, which closes it and drops the sealed report.
    async with session_scope() as db:
        assert await retention.expire_reports(db) == 1
    row = await stored(request)
    assert row.status == "expired"
    assert row.report_ciphertext is None
    assert row.delivered_at is None
    gone = await client.get(at.path(suffix=f"/{request}/report"), headers=at.auth)
    assert gone.status_code == 410


# --------------------------------------------------------------------------
# the Privacy page
# --------------------------------------------------------------------------


async def test_a_decision_needs_a_known_reason_and_happens_once(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, new_browser: Browser
) -> None:
    at = await seen(client)
    request = await opened(client, at, "access")
    privacy = await officer(at, new_browser)
    base = f"/api/v1/privacy/requests/{request}"

    assert (await privacy.post(f"{base}/approve", json={"reason": "because"})).status_code == 400
    assert (await privacy.post(f"{base}/reject", json={"reason": "because"})).status_code == 400
    assert (await stored(request)).status == "pending"

    assert (await privacy.post(f"{base}/reject", json={"reason": "other"})).status_code == 200
    for decided in (
        await privacy.post(f"{base}/reject", json={"reason": "other"}),
        await privacy.post(f"{base}/approve", json={"reason": "identity_verified"}),
    ):
        assert decided.status_code == 409
    unknown = f"/api/v1/privacy/requests/{uuid.uuid4()}/approve"
    assert (await privacy.post(unknown, json={"reason": "identity_verified"})).status_code == 404


async def test_approving_an_erasure_needs_a_fresh_code(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, new_browser: Browser
) -> None:
    at = await seen(client)
    request = await opened(client, at, "erasure")
    privacy = await officer(at, new_browser)
    await stale("priv-dr")
    refused = await privacy.post(
        f"/api/v1/privacy/requests/{request}/approve", json={"reason": "identity_verified"}
    )
    assert refused.status_code == 403
    assert (await stored(request)).status == "pending"
    assert await audited("data_request.approved") == []


async def test_a_request_whose_customer_is_gone_cannot_be_approved(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, new_browser: Browser
) -> None:
    at = await seen(client)
    request = await opened(client, at, "access")
    async with session_scope() as db:
        await db.execute(
            update(DataRequest).where(DataRequest.id == uuid.UUID(request)).values(end_user_id=None)
        )
    privacy = await officer(at, new_browser)
    refused = await privacy.post(
        f"/api/v1/privacy/requests/{request}/approve", json={"reason": "identity_verified"}
    )
    assert refused.status_code == 409
    assert "no longer exists" in refused.json()["error"]["message"]


async def test_the_request_list_filters_by_status_and_names_the_application(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, new_browser: Browser
) -> None:
    at = await seen(client)
    access = await opened(client, at, "access")
    erasure = await opened(client, at, "erasure")
    privacy = await officer(at, new_browser)
    await privacy.post(f"/api/v1/privacy/requests/{erasure}/reject", json={"reason": "other"})

    pending = (await privacy.get("/api/v1/privacy/requests?status=pending")).json()
    assert [r["id"] for r in pending] == [access]
    assert pending[0]["application"] == "Support Bot"
    assert pending[0]["opened_by"] == "application"
    rejected = (await privacy.get("/api/v1/privacy/requests?status=rejected")).json()
    assert [(r["id"], r["decided_by"]) for r in rejected] == [(erasure, "priv-dr")]
    assert len((await privacy.get("/api/v1/privacy/requests?limit=1")).json()) == 1
    assert (await privacy.get("/api/v1/privacy/requests?limit=0")).status_code == 422
    overview = (await privacy.get("/api/v1/privacy")).json()
    assert overview["requests"] == {"pending": 1, "rejected": 1}
    assert overview["consent"]["active"] == 1


async def test_staff_open_a_request_for_a_customer_once_per_kind(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, new_browser: Browser
) -> None:
    at = await seen(client)
    privacy = await officer(at, new_browser)
    found = (await client.get(f"/api/v1/applications/{at.app_id}/customers?q={CUSTOMER}")).json()
    customer = found["items"][0]["id"]
    base = f"/api/v1/applications/{at.app_id}/customers"

    made = await privacy.post(f"{base}/{customer}/data-requests", json={"type": "access"})
    assert made.status_code == 201, made.text
    assert made.json()["opened_by"] == "privacy"
    again = await privacy.post(f"{base}/{customer}/data-requests", json={"type": "access"})
    assert again.status_code == 409
    missing = await privacy.post(f"{base}/{uuid.uuid4()}/data-requests", json={"type": "access"})
    assert missing.status_code == 404
    (event,) = await audited("data_request.opened")
    assert event.after is not None
    assert event.after["by"] == "privacy"


async def test_training_settings_need_the_owner_a_fresh_code_and_the_server_key(
    client: httpx.AsyncClient,
    clean_db: None,
    mock_provider: None,
    new_browser: Browser,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    at = await seen(client)
    changed = await client.patch("/api/v1/privacy/settings", json={"retention_days": 30})
    assert changed.status_code == 200, changed.text
    assert changed.json()["retention_days"] == 30
    (event,) = await audited("organization.privacy_updated")
    assert event.after is not None
    assert event.after["retention_days"] == 30

    assert (
        await client.patch("/api/v1/privacy/settings", json={"retention_days": 3})
    ).status_code == 422
    monkeypatch.setattr(keys, "configured", lambda: False)
    refused = await client.patch("/api/v1/privacy/settings", json={"training_enabled": True})
    assert refused.status_code == 409
    assert "TRAINING_KEY" in refused.json()["error"]["message"]

    await stale("owner-a")
    stale_code = await client.patch("/api/v1/privacy/settings", json={"retention_days": 60})
    assert stale_code.status_code == 403
    privacy = await officer(at, new_browser)
    assert (
        await privacy.patch("/api/v1/privacy/settings", json={"retention_days": 60})
    ).status_code == 403
    assert len(await audited("organization.privacy_updated")) == 1


async def test_a_privacy_officer_recommends_and_the_owner_sees_it(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, new_browser: Browser
) -> None:
    at = await seen(client)
    privacy = await officer(at, new_browser)
    body = {"training_enabled": False, "retention_days": 90, "training_retention_days": 30}
    recommended = await privacy.post("/api/v1/privacy/recommendation", json=body)
    assert recommended.status_code == 200, recommended.text
    seen_by_owner = (await client.get("/api/v1/privacy")).json()["settings"]["recommendation"]
    assert seen_by_owner["by"] == "priv-dr"
    assert seen_by_owner["retention_days"] == 90
    assert (await client.post("/api/v1/privacy/recommendation", json=body)).status_code == 403


async def test_deleting_all_training_text_needs_the_typed_confirmation(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None
) -> None:
    await seen(client)
    unconfirmed = await client.post(
        "/api/v1/privacy/training/delete-all", json={"confirm": "delete"}
    )
    assert unconfirmed.status_code == 422
    assert await audited("training.deleted_all") == []
    done = await client.post("/api/v1/privacy/training/delete-all", json={"confirm": "DELETE"})
    assert done.status_code == 200, done.text
    (event,) = await audited("training.deleted_all")
    assert event.after == done.json()


async def test_the_erasure_log_names_who_approved_each_erasure(
    client: httpx.AsyncClient, clean_db: None, mock_provider: None, new_browser: Browser
) -> None:
    at = await seen(client)
    request = await opened(client, at, "erasure")
    privacy = await officer(at, new_browser)
    approved = await privacy.post(
        f"/api/v1/privacy/requests/{request}/approve", json={"reason": "requested_through_app"}
    )
    assert approved.status_code == 200, approved.text
    (erased,) = (await privacy.get("/api/v1/privacy/erasures")).json()
    assert erased["approved_by"] == "priv-dr"
    assert erased["application"] == "Support Bot"
    # Once erased, the request is found by its id alone, the customer id now gone.
    status = await client.get(at.path("anything", f"/{request}"), headers=at.auth)
    assert status.status_code == 200
    assert status.json()["status"] == "completed"
