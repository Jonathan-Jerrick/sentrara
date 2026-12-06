"""Demo Lender's borrower app (at LENDER_URL), and the
console steps Demo Lender's own staff take for its borrowers."""

from __future__ import annotations

import secrets
from collections.abc import Iterable, Mapping
from typing import Any

import httpx
from playwright.sync_api import Locator, Page, expect

from e2e import console
from e2e.api import Member, need, poll
from e2e.config import Settings

BORROWER_COOKIE = "lender_borrower"


def borrower_of(cookies: Iterable[Mapping[str, object]]) -> str:
    """The borrower id is the signed cookie's value before its signature."""
    value = next(c["value"] for c in cookies if str(c["name"]).endswith(BORROWER_COOKIE))
    return str(value).split(".")[0]


def start(page: Page, settings: Settings) -> str:
    page.goto(settings.lender)
    page.get_by_role("button", name="Start as a new borrower").click()
    expect(page.get_by_label("Your message")).to_be_visible()
    return borrower_of(page.context.cookies())


def send(page: Page, text: str) -> None:
    """Type and send, then wait until the app has finished with the answer."""
    page.get_by_label("Your message").fill(text)
    page.get_by_role("button", name="Send").click()
    expect(page.get_by_role("button", name="Sending…")).to_have_count(0, timeout=60_000)


def conversation(page: Page) -> Locator:
    return page.get_by_role("region", name="Conversation")


def meter_line(page: Page) -> Locator:
    return page.get_by_text("tokens used")


class Visitor:
    """The app's own API without a page, for a borrower whose journey is
    somewhere else (the Privacy officer's): the cookie and the CSRF header."""

    def __init__(self, settings: Settings) -> None:
        self.http = httpx.Client(base_url=settings.lender, timeout=90)
        self.borrower = ""

    def csrf(self) -> str:
        return next((v for k, v in self.http.cookies.items() if k.endswith("lender_csrf")), "")

    def call(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        if not self.csrf():
            self.http.get("/api/session")
        return self.http.request(method, path, headers={"x-csrf-token": self.csrf()}, **kwargs)

    def start(self) -> str:
        need(self.call("POST", "/api/borrowers", json={"profile": "personal"}), 201)
        self.borrower = borrower_of([{"name": k, "value": v} for k, v in self.http.cookies.items()])
        return self.borrower

    def say(self, text: str) -> None:
        body = {"text": text, "idempotency_key": secrets.token_hex(8)}
        need(self.call("POST", "/api/messages", json=body))

    def close(self) -> None:
        self.http.close()


def requests_of(officer: Member, borrower: str, kind: str) -> list[dict[str, Any]]:
    rows = need(officer.get("/api/v1/privacy/requests")).json()
    return [r for r in rows if r["customer_id"] == borrower and r["type"] == kind]


def request_of(officer: Member, borrower: str, kind: str) -> dict[str, Any]:
    """The one request of this kind the borrower's app filed in Sentrara."""
    return poll(
        lambda: next(iter(requests_of(officer, borrower, kind)), None),
        what=f"the {kind} request for {borrower}",
    )


def approve_in_console(page: Page, officer: Member, borrower: str, kind: str) -> None:
    """The Privacy officer approves one borrower's request on the Privacy page."""
    page.goto(page.url.split("/app")[0] + "/app/privacy")
    label = "Access" if kind == "access" else "Erasure"
    row = page.locator("li").filter(has_text=borrower).filter(has_text=label)
    expect(row).to_have_count(1)
    if kind == "access":
        button = row.get_by_role("button", name="Approve and build report")
    else:
        row.get_by_role("button", name="Approve erasure…").click()
        button = row.get_by_role("alertdialog").get_by_role("button", name="Erase permanently")
    # Approving an erasure needs a code from the last ten minutes.
    answer = console.sensitive(page, officer, button, "/approve")
    assert answer.ok, f"approving the {kind} request answered {answer.status}"
    expect(page.get_by_text("Approved", exact=True)).to_be_visible()
