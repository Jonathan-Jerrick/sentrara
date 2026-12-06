"""Journey 7: an alert rule written in the console fires, its incident opens and
is acknowledged there; a webhook endpoint added in the console receives a signed
delivery from the worker."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import shutil
import subprocess
from collections.abc import Iterator
from typing import Any

import httpx
import pytest
from playwright.sync_api import expect

from e2e import console
from e2e.api import Org, application, found, mint_key, need, poll
from e2e.config import Settings
from e2e.conftest import OpenPage

WORKER = "sentrara-worker-1"
AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
# A receiver of our own: it prints each request as one JSON line and answers 204.
RECEIVER = r"""
import base64, http.server, json, sys
class Hook(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get('content-length', 0)))
        print(json.dumps({'path': self.path, 'headers': dict(self.headers),
                          'body': base64.b64encode(body).decode()}), flush=True)
        self.send_response(204)
        self.end_headers()
    def log_message(self, *args):
        pass
http.server.HTTPServer(('127.0.0.1', int(sys.argv[1])), Hook).serve_forever()
"""


def refuse_a_call(settings: Settings, live_key: str) -> None:
    """A model the application does not allow: refused, with a ledger row."""
    with httpx.Client(base_url=settings.gateway, timeout=30) as gateway:
        refused = gateway.post(
            "/v1/chat/completions",
            headers={"authorization": f"Bearer {live_key}", "x-sentrara-user": "e2e-alert"},
            json={"model": "not-allowed-here", "messages": [{"role": "user", "content": "Hi"}]},
        )
    assert refused.status_code == 400, refused.text[:200]
    assert refused.json()["error"]["code"] == "model_not_allowed"


@pytest.fixture
def org(settings: Settings) -> Iterator[Org]:
    org = found(settings, "Alerts")
    org.app_id = application(org, "Alert bot", allowed_models=["demo"])
    yield org
    org.close()


def test_alert_fires_and_is_acknowledged(settings: Settings, open_page: OpenPage, org: Org) -> None:
    live = mint_key(org, org.app_id, "live")
    page = open_page()
    console.sign_in(page, settings, org.owner)
    console.go(page, "Alerts and incidents")
    rule = f"e2e refusals {secrets.token_hex(2)}"
    page.locator("#rule-name").fill(rule)
    page.get_by_label("Metric").select_option("refusals")
    page.get_by_label("Compared with").select_option("threshold")
    page.get_by_label("Value").fill("0")
    page.get_by_label("Over the last (minutes)").fill("5")
    page.get_by_label("Only over at least (calls)").fill("0")
    page.get_by_role("button", name="Add rule").click()
    expect(page.get_by_text("Rule added")).to_be_visible()
    rules = need(org.owner.get("/api/v1/alerts/rules")).json()
    mine = next(r for r in rules if r["name"] == rule)
    assert mine["metric"] == "refusals", mine
    assert float(mine["threshold"]) == 0, mine

    refuse_a_call(settings, live)

    # The worker judges every rule once a minute.
    def opened() -> dict[str, Any] | None:
        incidents = need(org.owner.get("/api/v1/incidents")).json()
        return next((i for i in incidents if i["kind"] == "alert"), None)

    incident = poll(opened, what="the alert's incident", timeout_s=150, every_s=2)
    assert incident["status"] == "open", incident
    page.reload()
    page.get_by_role("button", name=incident["title"]).first.click()
    page.wait_for_url(f"**/app/alerts?incident={incident['id']}")
    page.get_by_role("button", name="Acknowledge").click()
    expect(page.get_by_text("Acknowledged", exact=True)).to_be_visible()
    shown = need(org.owner.get(f"/api/v1/incidents/{incident['id']}")).json()
    assert shown["status"] == "acknowledged", shown["status"]
    assert any(line["kind"] == "acknowledged" for line in shown["timeline"]), shown["timeline"]


@pytest.fixture
def receiver() -> Iterator[tuple[str, int]]:
    """A throwaway container in the worker's network namespace, so the worker
    reaches it as localhost. Removed when the test ends."""
    if shutil.which("docker") is None:
        pytest.skip("docker is not available to run the local receiver")
    image = subprocess.run(
        ["docker", "inspect", "--format", "{{.Config.Image}}", WORKER],
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    if image.returncode != 0:
        pytest.skip(f"no {WORKER} container to share a network with")
    port = 18000 + secrets.randbelow(1000)
    name = f"e2e-webhook-{secrets.token_hex(4)}"
    subprocess.run(
        ["docker", "run", "--rm", "-d", "--name", name, f"--network=container:{WORKER}",
         "--entrypoint", "python", image.stdout.strip(), "-c", RECEIVER, str(port)],
        check=True, capture_output=True,
    )  # fmt: skip
    yield name, port
    subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)


def received(name: str) -> list[dict[str, Any]]:
    logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True, check=True)
    return [json.loads(line) for line in logs.stdout.splitlines() if line.startswith("{")]


def test_webhook_delivers_signed(
    settings: Settings, open_page: OpenPage, org: Org, receiver: tuple[str, int]
) -> None:
    name, port = receiver
    page = open_page()
    console.sign_in(page, settings, org.owner)
    console.go(page, "Webhooks")
    page.get_by_label("URL").fill(f"http://localhost:{port}/hook")
    with page.expect_response(
        lambda r: r.url.endswith("/api/v1/webhooks") and r.request.method == "POST"
    ) as answer:
        page.get_by_role("button", name="Add endpoint").click()
    if answer.value.status == 400:
        refusal = answer.value.json()["error"]["message"]
        pytest.skip(
            "the stack refuses a local receiver: the gateway and worker run without "
            f"OUTBOUND_ALLOW_LOCALHOST_HTTP=true, so creating it answered {refusal!r}"
        )
    assert answer.value.status == 201, answer.value.text()
    secret = page.locator("code", has_text="whsec_")
    expect(secret).to_be_visible()
    signing = secret.inner_text().strip()

    templates = need(org.owner.get("/api/v1/policies/templates")).json()
    template = next(t for t in templates if t["name"] == "credentials-never-leave")
    policy = need(
        org.owner.post(
            "/api/v1/policies",
            json={
                "name": "e2e-credentials",
                "display_name": template["display_name"],
                "application_id": org.app_id,
                "definition": template["definition"],
            },
        )
    ).json()
    need(org.owner.post(f"/api/v1/policies/{policy['id']}/request-approval", json={}))
    need(
        org.owner.post(
            f"/api/v1/policies/{policy['id']}/approve",
            json={"note": "", "version": policy["version"]},
        )
    )
    live = mint_key(org, org.app_id, "live")
    with httpx.Client(base_url=settings.gateway, timeout=30) as gateway:
        blocked = gateway.post(
            "/v1/chat/completions",
            headers={"authorization": f"Bearer {live}", "x-sentrara-user": "e2e-hook"},
            json={"model": "demo", "messages": [{"role": "user", "content": f"key {AWS_KEY}"}]},
        )
    assert blocked.status_code == 403, blocked.text[:200]

    delivery = poll(
        lambda: next((r for r in received(name) if r["path"] == "/hook"), None),
        what="a delivery at the local receiver",
        timeout_s=90,
        every_s=1,
    )
    headers = {k.lower(): v for k, v in delivery["headers"].items()}
    body = base64.b64decode(delivery["body"])
    expected = hmac.new(
        signing.encode(), f"{headers['x-sentrara-timestamp']}.".encode() + body, hashlib.sha256
    ).hexdigest()
    assert hmac.compare_digest(headers["x-sentrara-signature"], f"v1={expected}")
    assert json.loads(body)["type"] == headers["x-sentrara-event"] == "call.blocked"
