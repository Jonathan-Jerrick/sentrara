"""Log lines: secrets and content never printed, by key, at any depth."""

from __future__ import annotations

import json
import logging

import pytest

from app.core.logging import JsonFormatter, secret_key


def _line(**extra: object) -> dict[str, object]:
    record = logging.LogRecord("t", logging.INFO, __file__, 1, "message", None, None)
    record.__dict__.update(extra)
    parsed: dict[str, object] = json.loads(JsonFormatter().format(record))
    return parsed


def test_top_level_fields_are_scrubbed_by_key() -> None:
    line = _line(
        password="hunter2-hunter2",
        access_token="tok-abc",
        provider_api_key="gsk_live",
        authorization="Bearer x",
        prompt="what is my PAN",
        prompt_tokens=42,
        detector="injection",
    )
    printed = json.dumps(line)
    for secret in ("hunter2", "tok-abc", "gsk_live", "Bearer x", "what is my PAN"):
        assert secret not in printed
    assert line["prompt_tokens"] == 42
    assert line["detector"] == "injection"


def test_nested_fields_are_scrubbed_by_key() -> None:
    line = _line(context={"headers": {"X-Api-Key": "k1", "Set-Cookie": "c1"}, "client_secret": "s"})
    printed = json.dumps(line)
    assert "k1" not in printed
    assert "c1" not in printed
    assert '"s"' not in printed


@pytest.mark.parametrize(
    ("name", "secret"),
    [
        ("token", True),
        ("session_token", True),
        ("x-api-key", True),
        ("apiKey", True),
        ("apikey", True),
        ("private_key", True),
        ("webhookSignature", True),
        ("signature", True),
        ("prompt_tokens", False),
        ("key_id", False),
        ("cache_key", False),
        ("tokens", False),
    ],
)
def test_which_names_count_as_secret(name: str, secret: bool) -> None:
    assert secret_key(name) is secret
