"""Journey 1, and journey 9 for it (phone width): a founder signs up, enrols
two-factor, creates an application, connects the Demo provider, mints a test
key, sends the setup checklist's test call and finds it in Calls."""

from __future__ import annotations

import re

import pytest
from playwright.sync_api import Page, expect

from e2e import console
from e2e.api import Member, chat, need, poll, username
from e2e.config import Settings
from e2e.conftest import OpenPage


def refresh_until_listed(page: Page, call_id: str) -> None:
    """The worker writes the call a moment after the gateway answers."""
    rows = page.locator("table tr[role=link]")

    def listed() -> bool:
        if rows.count():
            return True
        page.get_by_role("button", name="Refresh").click()
        return False

    poll(listed, what=f"call {call_id} in the Calls list", timeout_s=30)


@pytest.mark.parametrize("width", ["desktop", "phone"])
def test_founder_reaches_a_first_call(settings: Settings, open_page: OpenPage, width: str) -> None:
    page = open_page(width)
    founder = Member(settings, "owner", username(settings, f"founder-{width}"))
    organisation = f"qa-{settings.stamp} Founder {width}"

    page.goto(f"{settings.base}/signup")
    page.get_by_label("Organisation name").fill(organisation)
    page.get_by_label("Username").fill(founder.username)
    page.get_by_label("Password").fill(founder.password)
    signed = console.submit(
        page, page.get_by_role("button", name="Create organisation"), "/api/v1/auth/signup"
    )
    assert signed.ok, f"signup answered {signed.status}"
    console.enrol(page, founder)

    expect(page.get_by_role("heading", name="Applications", exact=True)).to_be_visible()
    page.get_by_role("link", name="Create the first one").click()
    page.get_by_label("Name").fill("Support bot")
    page.get_by_role("button", name="Create").click()
    page.wait_for_url(re.compile(r"/app/a/[0-9a-f-]+/settings$"))
    app_id = page.url.split("/app/a/")[1].split("/")[0]

    page.get_by_label("Provider").select_option("demo")
    page.get_by_role("button", name="Use the demo model").click()
    expect(page.get_by_role("button", name="Already on the demo model")).to_be_disabled()

    page.get_by_role("button", name="New key").click()
    page.locator("#key-name").fill("e2e test key")
    page.get_by_role("group", name="Kind").get_by_role("button", name="Test").click()
    page.get_by_role("button", name="Mint key").click()
    shown = page.locator("code", has_text=re.compile(r"^sentrara_test_"))
    expect(shown).to_be_visible()
    test_key = shown.inner_text().strip()

    console.go(page, "Setup checklist")
    with page.expect_response(lambda r: r.url.endswith(f"/{app_id}/test-call")) as answered:
        page.get_by_role("button", name="Send a test call").click()
    result = answered.value.json()
    assert answered.value.ok, result
    assert result["status"] == 200, result
    call_id = str(result["call_id"])
    expect(page.get_by_text("Test call answered 200")).to_be_visible()

    page.goto(f"{settings.base}/app/a/{app_id}")
    console.go(page, "Calls")
    refresh_until_listed(page, call_id)
    page.locator("table tr[role=link]").first.click()
    page.wait_for_url(f"**/app/a/{app_id}/calls/{call_id}")
    expect(page.get_by_role("heading", name="Call", exact=True)).to_be_visible()

    # Through the API, on the session the browser signed in to.
    api = Member(settings, "owner", founder.username).adopt(page.context.cookies())
    try:
        me = api.me()
        assert me["member"]["role"] == "owner"
        assert me["member"]["totp_enabled"] is True
        assert me["organization"]["name"] == organisation
        app = f"/api/v1/applications/{app_id}"
        assert need(api.get(app)).json()["name"] == "Support bot"
        assert need(api.get(f"{app}/provider")).json()["connection"]["provider"] == "demo"
        keys = need(api.get(f"{app}/keys")).json()
        mine = [k for k in keys if k["mode"] == "test" and test_key.startswith(k["key_prefix"])]
        assert len(mine) == 1, keys
        assert mine[0]["revoked_at"] is None, keys
        call = need(api.get(f"{app}/calls/{call_id}")).json()
        assert call["call_id"] == call_id, call
        assert call["is_test"] is True, call
        steps = {s["key"]: s["done"] for s in need(api.get("/api/v1/setup")).json()["steps"]}
        assert steps["application"], steps
        assert steps["provider"], steps
        assert steps["test_call"], steps
        # The key the page showed works at the gateway, answered by the mock.
        answer = chat(settings, test_key, "When is my EMI due?", "e2e-founder")
        assert answer.status_code == 200, answer.text[:200]
    finally:
        api.close()
