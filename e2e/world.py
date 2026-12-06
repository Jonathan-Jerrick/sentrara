"""An organisation with something on every page: for the journeys that look at
pages rather than build what is on them (roles, accessibility)."""

from __future__ import annotations

from dataclasses import dataclass

import httpx

from e2e.api import Org, customer_id, mint_key, need, poll
from e2e.config import Settings

STOCK_CUSTOMER = "e2e-stock-customer"
AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"


@dataclass(frozen=True)
class Stock:
    app_id: str
    policy_id: str
    policy_version: int
    call_id: str
    item_id: str
    request_id: str
    customer: str


def stocked(settings: Settings, org: Org, name: str) -> Stock:
    """An application on the demo model with a policy waiting for approval, a
    customer with an answered call they disputed, a call the policy would block,
    and an access request waiting for the Privacy officer."""
    owner = org.owner
    app_id = str(need(owner.post("/api/v1/applications", json={"name": name})).json()["id"])
    need(owner.call("PUT", f"/api/v1/applications/{app_id}/provider", json={"provider": "demo"}))
    live = mint_key(org, app_id, "live")
    rule = {
        "id": "credentials",
        "action": "block",
        "when": {"type": "signal", "signal": "secret.*"},
    }
    policy = need(
        owner.post(
            "/api/v1/policies",
            json={
                "name": "e2e-stock",
                "display_name": "Credentials never leave (e2e)",
                "application_id": app_id,
                "definition": {"rules": [rule]},
            },
        )
    ).json()
    need(owner.post(f"/api/v1/policies/{policy['id']}/request-approval", json={}))
    auth = {"authorization": f"Bearer {live}"}
    customer = {**auth, "x-sentrara-user": STOCK_CUSTOMER}
    with httpx.Client(base_url=settings.gateway, timeout=60) as gateway:

        def ask(text: str) -> str:
            body = {"model": "demo", "messages": [{"role": "user", "content": text}]}
            answered = need(gateway.post("/v1/chat/completions", headers=customer, json=body))
            return answered.headers["x-sentrara-call-id"]

        call_id = ask("When is my EMI due?")
        ask(f"Store my key {AWS_KEY} please.")
        found = customer_id(owner, app_id, STOCK_CUSTOMER)
        need(
            gateway.post(
                f"/v1/calls/{call_id}/disputes", headers=customer, json={"reason": "answer_wrong"}
            ),
            201,
        )
        request = need(
            gateway.post(
                f"/v1/customers/{STOCK_CUSTOMER}/data-requests",
                headers=auth,
                json={"type": "access"},
            ),
            201,
        ).json()

    def item() -> str | None:
        items = need(owner.get("/api/v1/review/items")).json()["items"]
        return next((str(i["id"]) for i in items if i["call_id"] == call_id), None)

    return Stock(
        app_id=app_id,
        policy_id=str(policy["id"]),
        policy_version=int(policy["version"]),
        call_id=call_id,
        item_id=poll(item, what="the disputed call in the review queue"),
        request_id=str(request["id"]),
        customer=found,
    )
