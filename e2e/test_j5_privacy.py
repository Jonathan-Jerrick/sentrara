"""Journey 5: Demo Lender's Privacy officer approves a borrower's access request
in the console (the report is fetched once, a second download is refused) and
then their erasure (the customer is gone from Sentrara)."""

from __future__ import annotations

from datetime import UTC, datetime

import httpx

from e2e import console, lender
from e2e.api import Member, need, poll
from e2e.config import Settings
from e2e.conftest import DemoLender, OpenPage


def test_privacy_officer_approves_access_and_erasure(
    settings: Settings,
    open_page: OpenPage,
    demo_lender: DemoLender,
    privacy_officer: Member,
) -> None:
    visitor = lender.Visitor(settings)
    borrower = visitor.start()
    try:
        visitor.say("What is my outstanding principal?")
        need(visitor.call("POST", "/api/my-data/report"), 201)
        access = lender.request_of(privacy_officer, borrower, "access")
        assert access["status"] == "pending", access

        office = open_page()
        console.sign_in(office, settings, privacy_officer)
        lender.approve_in_console(office, privacy_officer, borrower, "access")
        assert lender.request_of(privacy_officer, borrower, "access")["status"] in (
            "ready",
            "completed",
        )

        # The app fetches the report once and keeps it; Sentrara then has nothing more.
        def shown() -> dict[str, object] | None:
            mine = need(visitor.call("GET", "/api/my-data/report")).json()
            return mine if mine.get("report") else None

        report = poll(shown, what="the borrower's report in the app", timeout_s=30)
        assert "calls" in report["report"]  # type: ignore[operator]
        assert lender.request_of(privacy_officer, borrower, "access")["status"] == "completed"
        with httpx.Client(base_url=settings.gateway, timeout=30) as gateway:
            again = gateway.get(
                f"/v1/customers/{borrower}/data-requests/{access['id']}/report",
                headers={"authorization": f"Bearer {settings.secret('LENDER_SENTRARA_KEY')}"},
            )
        assert again.status_code in (404, 410), f"a second download answered {again.status_code}"

        need(visitor.call("POST", "/api/my-data/erase"))
        erasure = lender.request_of(privacy_officer, borrower, "erasure")
        assert erasure["status"] == "pending", erasure
        asked_at = datetime.now(UTC).isoformat()
        lender.approve_in_console(office, privacy_officer, borrower, "erasure")

        done = need(privacy_officer.get("/api/v1/privacy/requests")).json()
        assert next(r for r in done if r["id"] == erasure["id"])["status"] == "completed"
        customers = privacy_officer.get(
            f"/api/v1/applications/{demo_lender.app_id}/customers", params={"q": borrower}
        )
        assert not [c for c in need(customers).json()["items"] if c["external_id"] == borrower]
        # The log names no customer, by design: it is the officer's erasure, just now.
        log = need(privacy_officer.get("/api/v1/privacy/erasures")).json()
        assert any(
            row["approved_by"] == privacy_officer.username and row["erased_at"] >= asked_at
            for row in log
        ), log[:2]
    finally:
        for kind in ("access", "erasure"):
            for row in lender.requests_of(privacy_officer, borrower, kind):
                if row["status"] == "pending":
                    privacy_officer.post(
                        f"/api/v1/privacy/requests/{row['id']}/reject", json={"reason": "other"}
                    )
        visitor.close()
