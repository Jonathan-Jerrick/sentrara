"""The gateway end to end, with a programmable provider in place of a real one.

Only the network is faked. The SSE re-framing, the capture, the error
translation, the policy evaluation and the record are all the real code, because
those are the parts that have actually been wrong.
"""

from __future__ import annotations

import uuid
from typing import Any

import httpx
import pytest

from app.core import jsonio
from app.db.models import Policy
from app.modules.detect import pipeline as detect
from app.modules.gateway import pipeline, relay
from tests.conftest import sse

MODEL = "groq/openai/gpt-oss-20b"

# AWS publishes this example key id as permanently non-functional. Assembled from
# parts so this file never carries a string a secret scanner has to adjudicate.
FAKE_AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"


def completion(content: str = "hello world", **usage: int) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "id": "chatcmpl-1",
            "object": "chat.completion",
            "model": "openai/gpt-oss-20b",
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": content},
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": usage.get("tokens_in", 11),
                "completion_tokens": usage.get("tokens_out", 3),
            },
        },
    )


def ask(content: str = "hi", **extra: Any) -> dict[str, Any]:
    return {"model": MODEL, "messages": [{"role": "user", "content": content}], **extra}


async def test_a_completion_is_returned_unchanged(
    client: httpx.AsyncClient, mock_upstream: dict[str, Any], records: list[dict[str, Any]]
) -> None:
    mock_upstream["handler"] = lambda request: completion()

    response = await client.post("/v1/chat/completions", json=ask())

    assert response.status_code == 200
    body = response.json()
    assert body["choices"][0]["message"]["content"] == "hello world"
    assert response.headers["x-sentrara-call-id"]

    assert len(records) == 1
    assert records[0]["tokens_in"] == 11
    assert records[0]["status"] == "ok"


async def test_the_provider_prefix_is_stripped_before_forwarding(
    client: httpx.AsyncClient, mock_upstream: dict[str, Any]
) -> None:
    """Groq's own model ids contain slashes, so only the first one is ours."""
    mock_upstream["handler"] = lambda request: completion()

    await client.post("/v1/chat/completions", json=ask())

    sent = jsonio.loads(mock_upstream["requests"][0].content)
    assert sent["model"] == "openai/gpt-oss-20b"


async def test_a_provider_client_error_keeps_its_status(
    client: httpx.AsyncClient, mock_upstream: dict[str, Any]
) -> None:
    """A model typo is the caller's to fix. Reporting it as a 502 sends them to
    read the wrong logs."""
    mock_upstream["handler"] = lambda request: httpx.Response(
        404, json={"error": {"message": "The model `nope` does not exist"}}
    )

    response = await client.post("/v1/chat/completions", json=ask())

    assert response.status_code == 404
    assert "does not exist" in response.json()["error"]["message"]


async def test_a_provider_server_error_becomes_a_502(
    client: httpx.AsyncClient, mock_upstream: dict[str, Any]
) -> None:
    mock_upstream["handler"] = lambda request: httpx.Response(
        503, json={"error": {"message": "overloaded"}}
    )

    response = await client.post("/v1/chat/completions", json=ask())

    assert response.status_code == 502


async def test_a_failed_call_is_recorded_like_any_other(
    client: httpx.AsyncClient, mock_upstream: dict[str, Any], records: list[dict[str, Any]]
) -> None:
    """A non-streaming call that failed upstream is in the ledger too, or "how
    often is this provider rejecting us" has no answer."""
    mock_upstream["handler"] = lambda request: httpx.Response(
        503, json={"error": {"message": "overloaded"}}
    )

    await client.post("/v1/chat/completions", json=ask())

    assert len(records) == 1
    assert records[0]["status"] == "error"
    assert records[0]["error_code"] == "503"
    # The provider never answered, so there is nothing to charge for and no
    # response to fingerprint. A cost invented here would land on an invoice
    # reconciliation as an unexplained line.
    assert records[0]["tokens_out"] == 0
    assert records[0]["response_sha256"] == ""


async def test_a_provider_client_error_is_recorded_with_its_own_status(
    client: httpx.AsyncClient, mock_upstream: dict[str, Any], records: list[dict[str, Any]]
) -> None:
    mock_upstream["handler"] = lambda request: httpx.Response(
        404, json={"error": {"message": "The model `nope` does not exist"}}
    )

    await client.post("/v1/chat/completions", json=ask())

    assert len(records) == 1
    assert records[0]["error_code"] == "404"


async def test_an_unreachable_provider_is_recorded(
    client: httpx.AsyncClient, mock_upstream: dict[str, Any], records: list[dict[str, Any]]
) -> None:
    """A transport failure never reaches a status code, so the record is the
    only evidence the attempt happened at all."""

    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    mock_upstream["handler"] = refuse

    response = await client.post("/v1/chat/completions", json=ask())

    assert response.status_code == 503
    assert len(records) == 1
    assert records[0]["status"] == "error"


async def test_a_failed_stream_is_recorded_too(
    client: httpx.AsyncClient, mock_upstream: dict[str, Any], records: list[dict[str, Any]]
) -> None:
    """The streaming half of the same guarantee, so the two paths cannot drift
    apart again without a test noticing."""
    mock_upstream["handler"] = lambda request: httpx.Response(
        503, json={"error": {"message": "overloaded"}}
    )

    await client.post("/v1/chat/completions", json=ask(stream=True))

    assert len(records) == 1
    assert records[0]["status"] == "error"


async def test_errors_on_the_v1_surface_use_the_openai_envelope(client: httpx.AsyncClient) -> None:
    """SDKs branch on `type`. Our own shape makes them raise with no message."""
    response = await client.post("/v1/chat/completions", json={"model": MODEL, "messages": []})

    assert response.status_code == 400
    error = response.json()["error"]
    assert {"message", "type", "param", "code"} <= set(error)


async def test_a_stream_is_reframed_without_a_stray_blank_event(
    client: httpx.AsyncClient, mock_upstream: dict[str, Any], records: list[dict[str, Any]]
) -> None:
    """An extra newline reads as an empty event: curl looks fine and the OpenAI
    SDK yields nothing at all."""
    chunk = jsonio.dumps(
        {"choices": [{"index": 0, "delta": {"content": "hi"}, "finish_reason": None}]}
    ).decode()
    mock_upstream["handler"] = lambda request: sse(chunk, chunk)

    response = await client.post("/v1/chat/completions", json=ask(stream=True))
    body = response.text

    assert response.status_code == 200
    assert "\n\n\n" not in body
    # The guard re-frames text by window, so the count of frames is its own;
    # every frame is a well-formed event and the text arrives whole.
    frames = [f for f in body.split("\n\n") if f]
    assert all(f.startswith("data: ") for f in frames)
    assert frames[-1] == "data: [DONE]"
    text = "".join(
        (jsonio.loads(f[6:])["choices"] or [{}])[0].get("delta", {}).get("content") or ""
        for f in frames[:-1]
    )
    assert text == "hihi"


async def test_a_streamed_call_is_recorded_as_a_fingerprint_not_text(
    client: httpx.AsyncClient, mock_upstream: dict[str, Any], records: list[dict[str, Any]]
) -> None:
    parts = [
        jsonio.dumps({"choices": [{"index": 0, "delta": {"content": word}}]}).decode()
        for word in ("one ", "two")
    ]
    usage = jsonio.dumps(
        {"choices": [], "usage": {"prompt_tokens": 7, "completion_tokens": 2}}
    ).decode()
    mock_upstream["handler"] = lambda request: sse(*parts, usage)

    await client.post("/v1/chat/completions", json=ask(stream=True))
    # The relay records in its own task, deliberately: the response body ends
    # when upstream stops sending, and the record is written after that so a
    # client is never kept waiting on our bookkeeping. Asserting straight after
    # the post is therefore a race, which this test lost only once the tier-1
    # detectors were real enough to take measurable time on the response side.
    # `drain` is the same wait the app performs at shutdown.
    await relay.drain()

    # No text leaves the request: the record carries each side's SHA-256 and
    # nothing a person could read back.
    assert len(records) == 1
    assert "prompt" not in records[0]
    assert "response" not in records[0]
    assert records[0]["response_sha256"] == pipeline.sha("one two")
    assert records[0]["tokens_out"] == 2


async def test_usage_is_requested_on_streams_so_cost_is_measured_not_guessed(
    client: httpx.AsyncClient, mock_upstream: dict[str, Any]
) -> None:
    mock_upstream["handler"] = lambda request: sse("{}")

    await client.post("/v1/chat/completions", json=ask(stream=True))

    sent = jsonio.loads(mock_upstream["requests"][0].content)
    assert sent["stream_options"] == {"include_usage": True}


async def test_the_callers_own_stream_options_win(
    client: httpx.AsyncClient, mock_upstream: dict[str, Any]
) -> None:
    mock_upstream["handler"] = lambda request: sse("{}")

    await client.post(
        "/v1/chat/completions", json=ask(stream=True, stream_options={"include_usage": False})
    )

    sent = jsonio.loads(mock_upstream["requests"][0].content)
    assert sent["stream_options"] == {"include_usage": False}


async def test_a_parameter_the_provider_rejects_is_stripped_and_declared(
    client: httpx.AsyncClient, mock_upstream: dict[str, Any]
) -> None:
    mock_upstream["handler"] = lambda request: completion()

    response = await client.post("/v1/chat/completions", json=ask(logprobs=True))

    sent = jsonio.loads(mock_upstream["requests"][0].content)
    assert "logprobs" not in sent
    assert response.headers["x-sentrara-stripped-params"] == "logprobs"


async def test_a_credential_in_the_prompt_is_scored_without_being_stored(
    client: httpx.AsyncClient, mock_upstream: dict[str, Any], records: list[dict[str, Any]]
) -> None:
    mock_upstream["handler"] = lambda request: completion()

    await client.post(
        "/v1/chat/completions",
        json=ask(f"my key is {FAKE_AWS_KEY}, debug this"),
    )

    signals = records[0]["signals"]
    assert signals["findings"]["secret.aws_access_key"] == {"prompt": 1}
    # Neither the matched value nor the text around it is anywhere in the
    # record. Keeping either would recreate the leak inside our own database.
    assert FAKE_AWS_KEY not in jsonio.dumps(records[0]).decode()
    assert "debug this" not in jsonio.dumps(records[0]).decode()


async def test_an_oversized_body_is_refused_before_it_is_parsed(client: httpx.AsyncClient) -> None:
    response = await client.post("/v1/chat/completions", json=ask("x" * 3_000_000))
    assert response.status_code == 413


async def test_a_body_that_is_not_json_is_a_400(client: httpx.AsyncClient) -> None:
    response = await client.post(
        "/v1/chat/completions", content=b"{ not json", headers={"content-type": "application/json"}
    )
    assert response.status_code == 400


# ---------------------------------------------------------------------------
# policies
# ---------------------------------------------------------------------------


def make_policy(application: Any, mode: str, definition: dict[str, Any]) -> Policy:
    return Policy(
        id=uuid.uuid4(),
        organization_id=application.organization_id,
        application_id=application.id,
        name="guard",
        display_name="Guard",
        mode=mode,
        definition=definition,
        version=1,
        # Enforcing means a revision was approved; these are what act.
        enforced_version=1 if mode == "enforce" else None,
        enforced_definition=definition if mode == "enforce" else None,
    )


SECRET_BLOCK = {
    "rules": [
        {
            "id": "no-secrets",
            "action": "block",
            "when": {"type": "signal", "signal": "secret.*", "where": "prompt"},
        }
    ]
}


@pytest.mark.parametrize("mode", ["off", "shadow"])
async def test_a_policy_that_is_not_enforcing_never_touches_the_call(
    mode: str,
    client: httpx.AsyncClient,
    mock_upstream: dict[str, Any],
    records: list[dict[str, Any]],
    policies: list[Policy],
    application: Any,
) -> None:
    policies.append(make_policy(application, mode, SECRET_BLOCK))
    mock_upstream["handler"] = lambda request: completion()

    response = await client.post("/v1/chat/completions", json=ask(f"key {FAKE_AWS_KEY} here"))

    assert response.status_code == 200
    assert len(mock_upstream["requests"]) == 1, "the provider must still have been called"


async def test_shadow_mode_records_what_it_would_have_done(
    client: httpx.AsyncClient,
    mock_upstream: dict[str, Any],
    records: list[dict[str, Any]],
    policies: list[Policy],
    application: Any,
) -> None:
    """The whole argument for shadow mode: the evidence exists before anything
    is blocked."""
    policies.append(make_policy(application, "shadow", SECRET_BLOCK))
    mock_upstream["handler"] = lambda request: completion()

    await client.post("/v1/chat/completions", json=ask(f"key {FAKE_AWS_KEY} here"))

    record = records[0]
    assert record["shadow_outcome"] == "blocked"
    assert record["status"] == "ok", "shadow mode changed nothing about the call"
    assert record["policy_mode"] == "shadow"
    assert record["signals"]["policies"]["guard"]["matched"] == ["no-secrets"]


async def test_enforce_mode_stops_the_request_before_the_provider_sees_it(
    client: httpx.AsyncClient,
    mock_upstream: dict[str, Any],
    records: list[dict[str, Any]],
    policies: list[Policy],
    application: Any,
) -> None:
    policies.append(make_policy(application, "enforce", SECRET_BLOCK))
    mock_upstream["handler"] = lambda request: completion()

    response = await client.post("/v1/chat/completions", json=ask(f"key {FAKE_AWS_KEY} here"))

    assert response.status_code == 403
    assert mock_upstream["requests"] == [], "the credential must not have been forwarded"
    # The customer sees the rule's message or a neutral default; rule and
    # policy names never leave Sentrara.
    assert response.json()["error"]["code"] == "policy_blocked"
    assert "no-secrets" not in response.text
    assert "Guard" not in response.text

    # Blocked calls are recorded too, because "what did the guardrail stop" is
    # the question the feature exists to answer.
    assert records[0]["status"] == "blocked"
    assert records[0]["outcome"] == "blocked"


async def test_a_blocked_call_never_decrypts_the_applications_credential(
    client: httpx.AsyncClient,
    mock_upstream: dict[str, Any],
    records: list[dict[str, Any]],
    policies: list[Policy],
    application: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The connection is resolved early so a misconfigured application still fails
    fast, but the key stays sealed until the request survives the verdict.

    Decrypting for a call that is about to be refused puts someone else's
    provider credential in this process's memory for no reason at all.
    """
    policies.append(make_policy(application, "enforce", SECRET_BLOCK))
    unsealed: list[str] = []
    original = pipeline.unseal_key

    def traced(connection: Any) -> str:
        key = original(connection)
        unsealed.append(key)
        return key

    monkeypatch.setattr(pipeline, "unseal_key", traced)

    blocked = await client.post("/v1/chat/completions", json=ask(f"key {FAKE_AWS_KEY} here"))

    assert blocked.status_code == 403
    assert unsealed == [], "a refused call decrypted the provider key anyway"

    # And the ordinary path still does decrypt, or this test would pass with
    # the whole feature broken.
    mock_upstream["handler"] = lambda request: completion()
    allowed = await client.post("/v1/chat/completions", json=ask("what is the capital of France"))

    assert allowed.status_code == 200
    assert len(unsealed) == 1


async def test_the_connection_is_resolved_before_any_scanning_is_paid_for(
    client: httpx.AsyncClient, mock_upstream: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The lookup stayed early when the decryption moved late.

    The connection decides `NoProviderConfigured`, and a misconfigured
    application must not pay for a 250 ms scan before being told its provider
    was never connected. Only the order is asserted here; the refusal itself
    is covered against a real database.
    """
    mock_upstream["handler"] = lambda request: completion()
    order: list[str] = []

    resolve = pipeline.provider_connection

    async def traced_resolve(*args: Any, **kwargs: Any) -> Any:
        order.append("resolve")
        return await resolve(*args, **kwargs)

    scan = detect.assess

    async def traced_scan(*args: Any, **kwargs: Any) -> Any:
        order.append("scan")
        return await scan(*args, **kwargs)

    monkeypatch.setattr(pipeline, "provider_connection", traced_resolve)
    monkeypatch.setattr(detect, "assess", traced_scan)

    await client.post("/v1/chat/completions", json=ask("hello"))

    assert order[0] == "resolve", f"scanning ran before the provider was resolved: {order}"


async def test_a_response_rule_withholds_a_non_streamed_answer(
    client: httpx.AsyncClient,
    mock_upstream: dict[str, Any],
    records: list[dict[str, Any]],
    policies: list[Policy],
    application: Any,
) -> None:
    """A non-streamed answer is still in hand when it is judged, so an enforcing
    block replaces it with the customer message before the customer sees it."""
    definition = {
        "rules": [
            {
                "id": "no-emails-out",
                "action": "block",
                "when": {"type": "signal", "signal": "pii.email", "where": "response"},
                "customer_message": "That answer is not available.",
            }
        ]
    }
    policies.append(make_policy(application, "enforce", definition))
    mock_upstream["handler"] = lambda request: completion("write to a@b.com")

    response = await client.post("/v1/chat/completions", json=ask())

    assert response.status_code == 200
    choice = response.json()["choices"][0]
    assert choice["message"]["content"] == "That answer is not available."
    assert choice["finish_reason"] == "content_filter"
    assert "a@b.com" not in response.text
    assert response.headers["x-sentrara-outcome"] == "blocked"
    assert records[0]["outcome"] == "blocked"


async def test_a_policy_that_no_longer_validates_does_not_take_the_call_down(
    client: httpx.AsyncClient,
    mock_upstream: dict[str, Any],
    policies: list[Policy],
    application: Any,
) -> None:
    policies.append(make_policy(application, "enforce", {"rules": [{"nonsense": True}]}))
    mock_upstream["handler"] = lambda request: completion()

    response = await client.post("/v1/chat/completions", json=ask())

    assert response.status_code == 200


# ---------------------------------------------------------------------------
# customers, allowances and consent on the request path
# ---------------------------------------------------------------------------

AADHAAR = "4987 1234 5679"

REDACT_IDS = {
    "rules": [
        {
            "id": "redact-id-in-request",
            "action": "redact",
            "when": {"type": "signal", "signal": "pii.aadhaar", "where": "prompt"},
            "unless": {"near_words": ["loan account"], "within_chars": 20},
            "customer_message": "We removed your Aadhaar number before sending.",
        },
        {
            "id": "redact-id-in-response",
            "action": "redact",
            "when": {"type": "signal", "signal": "pii.aadhaar", "where": "response"},
        },
    ]
}


async def test_a_redacted_request_never_carries_the_value_upstream(
    client: httpx.AsyncClient,
    mock_upstream: dict[str, Any],
    records: list[dict[str, Any]],
    policies: list[Policy],
    application: Any,
) -> None:
    policies.append(make_policy(application, "enforce", REDACT_IDS))
    mock_upstream["handler"] = lambda request: completion("noted")

    response = await client.post(
        "/v1/chat/completions",
        json={
            "model": MODEL,
            "messages": [
                {"role": "system", "content": "You help with loans."},
                {"role": "user", "content": f"my aadhaar is {AADHAAR}, update it"},
            ],
        },
    )

    sent = jsonio.loads(mock_upstream["requests"][0].content)
    assert sent["messages"][1]["content"] == "my aadhaar is [AADHAAR], update it"
    assert sent["messages"][0]["content"] == "You help with loans."
    assert response.headers["x-sentrara-outcome"] == "redacted"
    assert response.headers["x-sentrara-redactions"] == "1"
    assert "removed your Aadhaar" in response.headers["x-sentrara-message"]
    assert records[0]["outcome"] == "redacted"
    assert records[0]["redactions"] == 1
    assert AADHAAR not in jsonio.dumps(records[0]).decode()


async def test_an_exception_leaves_a_loan_account_number_alone(
    client: httpx.AsyncClient,
    mock_upstream: dict[str, Any],
    policies: list[Policy],
    application: Any,
) -> None:
    policies.append(make_policy(application, "enforce", REDACT_IDS))
    mock_upstream["handler"] = lambda request: completion("noted")

    response = await client.post(
        "/v1/chat/completions", json=ask(f"my loan account {AADHAAR} is overdue")
    )

    sent = jsonio.loads(mock_upstream["requests"][0].content)
    assert AADHAAR in sent["messages"][0]["content"]
    # The exception excuses the rule; the detector still saw an identifier, so
    # the default risk score may flag it, but nothing is removed.
    assert response.headers["x-sentrara-outcome"] != "redacted"
    assert response.headers["x-sentrara-redactions"] == "0"


async def test_a_non_streamed_answer_is_redacted_before_the_customer_sees_it(
    client: httpx.AsyncClient,
    mock_upstream: dict[str, Any],
    policies: list[Policy],
    application: Any,
) -> None:
    policies.append(make_policy(application, "enforce", REDACT_IDS))
    mock_upstream["handler"] = lambda request: completion(f"Your Aadhaar on file is {AADHAAR}.")

    response = await client.post("/v1/chat/completions", json=ask())

    assert (
        response.json()["choices"][0]["message"]["content"] == "Your Aadhaar on file is [AADHAAR]."
    )
    assert response.headers["x-sentrara-outcome"] == "redacted"


async def test_every_call_carries_the_result_headers(
    client: httpx.AsyncClient, mock_upstream: dict[str, Any]
) -> None:
    mock_upstream["handler"] = lambda request: completion()

    response = await client.post("/v1/chat/completions", json=ask())

    for header in (
        "x-sentrara-call-id",
        "x-sentrara-outcome",
        "x-sentrara-redactions",
        "x-sentrara-allowance-left",
    ):
        assert header in response.headers
    # No customer id, so no allowance applies.
    assert response.headers["x-sentrara-allowance-left"] == "unlimited"


async def test_grounding_documents_are_stripped_and_recorded_without_text(
    client: httpx.AsyncClient, mock_upstream: dict[str, Any], records: list[dict[str, Any]]
) -> None:
    mock_upstream["handler"] = lambda request: completion()
    documents = [{"id": "fees-v3", "text": "Late fee is 2% a month."}, {"id": "emi", "text": "EMI"}]

    await client.post("/v1/chat/completions", json=ask(sentrara={"context": documents}))

    sent = jsonio.loads(mock_upstream["requests"][0].content)
    assert "sentrara" not in sent
    meta = records[0]["signals"]["context"]
    assert meta["count"] == 2
    assert meta["ids"] == ["fees-v3", "emi"]
    assert len(meta["sha256"]) == 64
    assert "Late fee" not in jsonio.dumps(records[0]).decode()


async def test_malformed_grounding_is_refused(client: httpx.AsyncClient) -> None:
    response = await client.post(
        "/v1/chat/completions", json=ask(sentrara={"context": [{"id": 1}]})
    )
    assert response.status_code == 400


async def test_a_model_outside_the_allowed_list_is_refused(
    client: httpx.AsyncClient, mock_upstream: dict[str, Any], application: Any
) -> None:
    application.allowed_models = ["groq/openai/gpt-oss-120b"]
    response = await client.post("/v1/chat/completions", json=ask())

    assert response.status_code == 400
    error = response.json()["error"]
    assert error["code"] == "model_not_allowed"
    assert error["param"] == "model"
    assert mock_upstream["requests"] == []


async def test_a_call_with_no_customer_id_is_recorded_as_anonymous(
    client: httpx.AsyncClient, mock_upstream: dict[str, Any], records: list[dict[str, Any]]
) -> None:
    mock_upstream["handler"] = lambda request: completion()
    await client.post("/v1/chat/completions", json=ask())
    assert records[0]["customer_id"] is None
    assert records[0]["signals"]["anonymous"] is True


async def test_the_detectors_view_is_named_risk_band_not_outcome(
    client: httpx.AsyncClient, mock_upstream: dict[str, Any], records: list[dict[str, Any]]
) -> None:
    """`signals.outcome` once said "flagged" on a call recorded as "redacted"."""
    mock_upstream["handler"] = lambda request: completion()

    await client.post("/v1/chat/completions", json=ask(f"my key is {FAKE_AWS_KEY}"))

    signals = records[0]["signals"]
    assert "outcome" not in signals
    assert signals["risk_band"] in ("low", "high")


# --------------------------------------------------------------------------
# which provider answers
# --------------------------------------------------------------------------


def test_an_unprefixed_model_goes_to_the_connected_provider() -> None:
    from app.providers.registry import PROVIDERS, parse_model

    assert parse_model("gpt-4o-mini", default="openai") == (PROVIDERS["openai"], "gpt-4o-mini")
    assert parse_model("gpt-4o-mini")[0] is PROVIDERS["groq"]
    assert parse_model("groq/openai/gpt-oss-20b", default="openai") == (
        PROVIDERS["groq"],
        "openai/gpt-oss-20b",
    )


def test_a_demo_application_answers_any_model_name_from_the_demo() -> None:
    from app.modules.gateway.chat import _route
    from app.providers.registry import DEMO, PROVIDERS

    assert _route("groq/openai/gpt-oss-20b", DEMO) == (DEMO, "groq/openai/gpt-oss-20b")
    assert _route("demo/openai/gpt-oss-20b", DEMO) == (DEMO, "openai/gpt-oss-20b")
    # Anyone else naming the demo is routed to it, and refused for not having it.
    assert _route("demo/x", PROVIDERS["groq"]) == (DEMO, "x")


async def test_a_cap_rule_shortens_the_answer_the_provider_is_asked_for(
    client: httpx.AsyncClient,
    mock_upstream: dict[str, Any],
    policies: list[Policy],
    application: Any,
) -> None:
    cap = {
        "rules": [{"id": "short", "action": "cap", "max_tokens": 50, "when": {"type": "always"}}]
    }
    policies.append(make_policy(application, "enforce", cap))
    mock_upstream["handler"] = lambda request: completion()

    response = await client.post("/v1/chat/completions", json=ask("hi", max_tokens=400))

    assert response.status_code == 200
    assert jsonio.loads(mock_upstream["requests"][0].content)["max_tokens"] == 50


async def test_a_cap_rule_in_shadow_leaves_the_request_alone(
    client: httpx.AsyncClient,
    mock_upstream: dict[str, Any],
    policies: list[Policy],
    application: Any,
) -> None:
    cap = {
        "rules": [{"id": "short", "action": "cap", "max_tokens": 50, "when": {"type": "always"}}]
    }
    policies.append(make_policy(application, "shadow", cap))
    mock_upstream["handler"] = lambda request: completion()

    await client.post("/v1/chat/completions", json=ask("hi", max_tokens=400))

    assert jsonio.loads(mock_upstream["requests"][0].content)["max_tokens"] == 400
