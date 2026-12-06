"""Journey 8: a session that ends while its page is open sends the person back
to sign in, and an action needing a fresh code asks for one, refuses a wrong
code and completes on the right one.

Idle expiry itself (a session unused for its limit) cannot be forced against
the shared stack: its limits are 30 minutes and 8 hours, and nothing outside
the database can age a session. `infra/security_check.py` proves the server
side with a child process running two-second limits. What a person sees is the
same for an expired session and an ended one (every request answers 401), so
this drives the ended one from a second browser.

A sign-in counts as the fresh code for ten minutes, so the step-up dialog only
appears for an older session: the suite signs a Developer in at its start
(`aged_session` in conftest) and this test waits until that session is older
than the stack's STEP_UP_S. Run last (as e2e/run.sh does), it seldom waits.
"""

from __future__ import annotations

import time

from playwright.sync_api import expect

from e2e import console
from e2e.api import Member, found, need, poll
from e2e.config import Settings
from e2e.conftest import AgedSession, OpenPage


def test_an_ended_session_goes_back_to_sign_in(settings: Settings, open_page: OpenPage) -> None:
    org = found(settings, "Sessions")
    # Only the two browsers' sessions remain, so the Account page lists exactly those.
    need(org.owner.post("/api/v1/auth/logout"), 204)
    try:
        first = open_page()
        console.sign_in(first, settings, org.owner)
        second = open_page()
        console.sign_in(second, settings, org.owner)

        console.go(second, "Account")
        other = second.locator("tbody tr").filter(has_not_text="this one")
        expect(other).to_have_count(1)
        other.get_by_role("button", name="End").click()
        expect(second.get_by_text("Session ended")).to_be_visible()

        ended = Member(settings, "owner", org.owner.username).adopt(first.context.cookies())
        still = Member(settings, "owner", org.owner.username).adopt(second.context.cookies())
        try:
            assert ended.get("/api/v1/auth/me").status_code == 401
            sessions = need(still.get("/api/v1/auth/sessions")).json()
            assert [s["current"] for s in sessions] == [True], sessions
        finally:
            ended.close()
            still.close()

        # The open page learns on its next request, and goes to sign in.
        console.menu(first).get_by_role("link", name="Members and security").click()
        first.wait_for_url("**/login")
        expect(first.get_by_role("heading", name="Sign in")).to_be_visible()
    finally:
        org.close()


def test_step_up_asks_refuses_a_wrong_code_and_completes(
    settings: Settings, open_page: OpenPage, aged_session: AgedSession
) -> None:
    developer, app_id = aged_session.member, aged_session.app_id
    poll(
        lambda: time.monotonic() > aged_session.signed_in + settings.step_up_s + 2,
        what=f"the developer's sign-in to be over {settings.step_up_s} s old",
        timeout_s=settings.step_up_s + 30,
        every_s=1,
    )
    page = open_page()
    page.context.add_cookies(
        [{"name": n, "value": v, "url": settings.base} for n, v in aged_session.cookies.items()]
    )
    page.goto(f"{settings.base}/app/a/{app_id}/settings")
    page.get_by_role("button", name="New key").click()
    page.locator("#key-name").fill("e2e live key")
    page.get_by_role("group", name="Kind").get_by_role("button", name="Live").click()
    with page.expect_response(lambda r: r.url.endswith("/keys")) as asked:
        page.get_by_role("button", name="Mint key").click()
    assert asked.value.status == 403
    assert "STEP_UP_REQUIRED" in asked.value.text()

    dialog = console.step_up_dialog(page)
    expect(dialog).to_be_visible()
    assert developer.totp is not None
    dialog.get_by_label("Code from the app").fill(developer.totp.wrong())
    refused = console.submit(
        page, dialog.get_by_role("button", name="Confirm"), "/api/v1/auth/step-up"
    )
    assert refused.status == 400, refused.status
    expect(dialog.get_by_text("That code is not right.")).to_be_visible()
    expect(dialog).to_be_visible()

    with page.expect_response(lambda r: r.url.endswith("/keys") and r.ok) as minted:
        console.step_up(page, developer)
    shown = page.locator("code", has_text="sentrara_live_")
    expect(shown).to_be_visible()
    key = minted.value.json()
    assert shown.inner_text().strip() == key["api_key"]

    owner = aged_session.owner
    keys = need(owner.get(f"/api/v1/applications/{app_id}/keys")).json()
    assert [k["mode"] for k in keys if key["api_key"].startswith(k["key_prefix"])] == ["live"]
    events = need(owner.get("/api/v1/audit", params={"limit": 200})).json()["items"]
    mine = [e["action"] for e in events if e["member"] == developer.username]
    assert "member.step_up_failed" in mine, mine
    assert "member.step_up" in mine, mine
