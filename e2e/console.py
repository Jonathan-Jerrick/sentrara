"""Driving the staff console the way a person does: forms, buttons, the menu."""

from __future__ import annotations

import re

from playwright.sync_api import Locator, Page, Response, expect

from e2e.api import Member, Totp, next_minute
from e2e.config import Settings


def submit(page: Page, button: Locator, path: str, method: str = "POST") -> Response:
    """Press `button` and return the API's answer to the request it makes. The
    sign-in routes are rate limited per address in minute windows shared with
    every other checker: a 429 waits for the next window and presses again."""
    while True:
        with page.expect_response(
            lambda r: r.url.split("?")[0].endswith(path) and r.request.method == method
        ) as answer:
            button.click()
        response = answer.value
        if response.status != 429:
            return response
        next_minute()


def sign_in(page: Page, settings: Settings, member: Member) -> None:
    assert member.totp is not None
    page.goto(f"{settings.base}/login")
    page.locator("#username").fill(member.username)
    page.locator("#password").fill(member.password)
    first = submit(page, page.get_by_role("button", name="Sign in"), "/api/v1/auth/login")
    assert first.status == 401, f"sign-in answered {first.status}, not a request for a code"
    code = page.locator("#code")
    for _ in range(3):
        code.fill(member.totp.code())
        # A code another checker of a shared account used first is refused: the next one.
        if submit(page, page.get_by_role("button", name="Verify"), "/api/v1/auth/login").ok:
            break
    page.wait_for_url(re.compile(r"/app(/|$)(?!two-factor)"))


def enrol(page: Page, member: Member) -> None:
    """Set up two-factor from the key the page shows, as a person typing it into
    an authenticator app would."""
    page.wait_for_url("**/app/two-factor")
    key = page.locator("pre").first
    expect(key).to_have_text(re.compile(r"^[A-Z2-7]{16,}$"))
    member.totp = Totp(key.inner_text().strip())
    page.locator("#code").fill(member.totp.code())
    turned_on = submit(
        page, page.get_by_role("button", name="Turn on two-factor"), "/api/v1/auth/totp/verify"
    )
    assert turned_on.ok, f"enrolment answered {turned_on.status}"
    page.wait_for_url(re.compile(r"/app/?$"))


def open_invite(page: Page, link: str) -> None:
    """Open an invite link until it shows its form. The link's first request and
    the join share the invite routes' ten a minute per address; past it, wait
    for the next minute. A preview refused because a parallel answer replaced
    the CSRF cookie is sent again by the console itself, so it is not the one
    that counts."""
    opened = False
    while True:
        with page.expect_response(
            lambda r: r.url.endswith("/invites/preview") and r.status != 403
        ) as preview:
            # The same address again is a same-page jump with no request: reload.
            page.reload() if opened else page.goto(link)
        opened = True
        if preview.value.status != 429:
            break
        next_minute()
    expect(page.get_by_role("heading", name="Join")).to_be_visible()


def step_up_dialog(page: Page) -> Locator:
    return page.get_by_role("dialog", name="Confirm it's you")


def step_up(page: Page, member: Member) -> None:
    """Enter a code in the step-up dialog that is on screen."""
    assert member.totp is not None
    dialog = step_up_dialog(page)
    for _ in range(3):
        dialog.get_by_label("Code from the app").fill(member.totp.code())
        confirm = dialog.get_by_role("button", name="Confirm")
        if submit(page, confirm, "/api/v1/auth/step-up").ok:
            expect(dialog).to_be_hidden()
            return
    raise AssertionError("no code was accepted in the step-up dialog")


def sensitive(
    page: Page, member: Member, button: Locator, path: str, method: str = "POST"
) -> Response:
    """Press a button whose request may need a fresh code. If the server asks
    (403 STEP_UP_REQUIRED) the console opens the dialog; a code is entered and
    the console repeats the request. Returns the answer that settled it."""

    def matches(response: Response) -> bool:
        return response.url.split("?")[0].endswith(path) and response.request.method == method

    with page.expect_response(matches) as first:
        button.click()
    if first.value.status != 403 or "STEP_UP_REQUIRED" not in first.value.text():
        return first.value
    with page.expect_response(matches) as repeated:
        step_up(page, member)
    return repeated.value


def menu(page: Page) -> Locator:
    """The sidebar (its pages, then Account and Sign out); at phone width it is
    a drawer behind the menu button."""
    side = page.locator("aside").filter(has=page.locator("nav[aria-label=Main]"))
    side = side.filter(visible=True)
    opener = page.get_by_role("button", name="Open menu").filter(visible=True)
    expect(side.or_(opener).first).to_be_visible()
    if not side.count():
        opener.click()
    expect(side).to_be_visible()
    return side


def go(page: Page, label: str) -> None:
    """Open a page from the sidebar by its label."""
    link = menu(page).get_by_role("link", name=label, exact=True)
    link.click()
    expect(page.get_by_role("heading", level=1).first).to_be_visible()


def sidebar_labels(page: Page) -> list[str]:
    labels = menu(page).locator("nav[aria-label=Main]").get_by_role("link").all_inner_texts()
    if page.get_by_role("button", name="Close menu").is_visible():
        page.get_by_role("button", name="Close menu").click()
    return [label.strip() for label in labels]
