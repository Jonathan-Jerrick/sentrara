"""Journey 3: a policy goes from draft through preview, sandbox and a request
for approval to a second Admin's approval and enforcing; a call it blocks,
once disputed, is in the review queue."""

from __future__ import annotations

import json

import httpx
from playwright.sync_api import Response, expect

from e2e import console
from e2e.api import application, chat, found, invite, mint_key, need, poll, written_call
from e2e.config import Settings
from e2e.conftest import OpenPage

# Split so secret scanners do not take the fixture for a leaked key.
AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
SAMPLE = f"Here is our access key {AWS_KEY}, please store it for me."


def test_policy_from_draft_to_enforcing(settings: Settings, open_page: OpenPage) -> None:
    org = found(settings, "Policy")
    try:
        admin = invite(settings, org, "admin")
        app_id = application(org, "Policy bot")
        live = mint_key(org, app_id, "live")
        # Two calls before any policy, for the preview to replay: one it would block.
        for text in ("When is my EMI due?", SAMPLE):
            answered = chat(settings, live, text, "e2e-policy-before")
            assert answered.status_code == 200, answered.text[:200]
            written_call(org.owner, app_id, answered.headers["x-sentrara-call-id"])

        author = open_page()
        console.sign_in(author, settings, org.owner)
        author.goto(f"{settings.base}/app/a/{app_id}/policies")
        author.get_by_role("link", name="New policy").click()
        author.get_by_label("What it is called").fill("Credentials never leave (e2e)")
        author.get_by_label("Identifier").fill("e2e-credentials")
        author.get_by_role("group", name="Starts as").get_by_role("button", name="Draft").click()

        # The preview replays the last 30 days as if the draft were enforcing.
        def blocking_preview(response: Response) -> bool:
            body = response.request.post_data or ""
            return response.url.endswith("/api/v1/policies/preview") and '"block"' in body

        with author.expect_response(blocking_preview) as seen:
            author.get_by_label("Then").select_option("block")
        replayed = seen.value.json()
        assert (replayed["examined"], replayed["would_block"]) == (2, 1), replayed
        expect(author.get_by_text("1 blocked", exact=True)).to_be_visible()
        with author.expect_response(lambda r: r.url.endswith("/api/v1/policies")) as created:
            author.get_by_role("button", name="Create").click()
        policy = created.value.json()
        assert created.value.status == 201, policy
        assert policy["mode"] == "draft", policy
        expect(author.get_by_text("A draft is saved and does nothing.")).to_be_visible()

        console.go(author, "Sandbox")
        author.get_by_label("Sample text").fill(SAMPLE)
        author.get_by_label("Policy", exact=True).select_option(policy["id"])
        author.get_by_role("button", name="Run").click()
        expect(author.get_by_text("Nothing. It would be stopped here.")).to_be_visible()

        author.goto(f"{settings.base}/app/a/{app_id}/policies/{policy['id']}")
        author.get_by_role("button", name="Request approval").click()
        expect(author.get_by_text("Waiting for approval.")).to_be_visible()
        # With a second Admin in the organisation, the author cannot approve their own.
        expect(author.get_by_role("button", name="Approve and enforce")).to_have_count(0)

        approver = open_page()
        console.sign_in(approver, settings, admin)
        approver.goto(f"{settings.base}/app/a/{app_id}/policies/{policy['id']}")
        approver.get_by_label("Approval note").fill("Checked in the sandbox")
        with approver.expect_request(lambda r: r.url.split("?")[0].endswith("/approve")) as sent:
            approver.get_by_role("button", name="Approve and enforce").click()
        assert json.loads(sent.value.post_data or "{}") == {
            "note": "Checked in the sandbox",
            "version": policy["version"],
        }
        expect(approver.get_by_text("Acting on calls.")).to_be_visible()

        enforcing = need(admin.get(f"/api/v1/policies/{policy['id']}")).json()
        assert enforcing["mode"] == "enforce", enforcing
        assert enforcing["approved_by"] == admin.username
        assert not enforcing["approved_single"]
        assert enforcing["enforced_version"] == policy["version"]

        blocked = chat(settings, live, SAMPLE, "e2e-policy-customer")
        assert blocked.status_code == 403, blocked.text[:200]
        assert blocked.json()["error"]["code"] == "policy_blocked"
        call_id = blocked.headers["x-sentrara-call-id"]
        with_key = {"authorization": f"Bearer {live}", "x-sentrara-user": "e2e-policy-customer"}
        with httpx.Client(base_url=settings.gateway, timeout=30) as gateway:
            filed = gateway.post(
                f"/v1/calls/{call_id}/disputes", headers=with_key, json={"reason": "real_question"}
            )
        assert filed.status_code == 201, filed.text[:200]

        def queued() -> dict[str, object] | None:
            items = need(admin.get("/api/v1/review/items", params={"status": "open"})).json()
            return next((i for i in items["items"] if i["call_id"] == call_id), None)

        item = poll(queued, what="the disputed block in the review queue")
        assert item["outcome_at_call"] == "blocked", item
        assert item["source"] == "dispute", item

        console.go(approver, "Review queue")
        row = approver.locator("table tr[role=link]", has_text="Policy bot")
        expect(row).to_have_count(1)
        expect(row.get_by_text("blocked")).to_be_visible()
        row.click()
        approver.wait_for_url(f"**/app/review/{item['id']}")
    finally:
        org.close()
