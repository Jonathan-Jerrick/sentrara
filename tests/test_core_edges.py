"""The core's remaining refusals and edges: settings that must not load, a
cross-site write, error envelopes, log scrubbing limits, malformed URLs and
checkpoint signatures that must not verify."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import socket
import sys
from collections.abc import AsyncIterator

import httpx
import pytest
from pydantic import ValidationError

from app.core import csrf, outbound, signing
from app.core.config import Settings, get_settings
from app.core.errors import AppError, RateLimited
from app.core.logging import JsonFormatter, configure
from app.main import create_app
from tests.production import KEY, ready

# --------------------------------------------------------------------------
# settings
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "given",
    ["postgres://db:5432/sentrara", "postgresql://db:5432/sentrara"],
)
def test_a_hosting_providers_database_url_gets_the_async_driver(given: str) -> None:
    settings = Settings(_env_file=None, database_url=given)
    assert settings.database_url == "postgresql+asyncpg://db:5432/sentrara"


def test_a_url_that_already_names_the_driver_is_left_alone() -> None:
    url = "postgresql+asyncpg://db:5432/sentrara"
    assert Settings(_env_file=None, database_url=url).database_url == url


@pytest.mark.parametrize("field", ["credential_key", "checkpoint_key", "training_key"])
@pytest.mark.parametrize("value", ["ab" * 31, "zz" * 32, "ab" * 33])
def test_a_key_that_is_not_64_hex_characters_is_refused(field: str, value: str) -> None:
    with pytest.raises(ValidationError, match="64 hexadecimal"):
        Settings(_env_file=None, **{field: value})  # type: ignore[arg-type]


def test_a_default_rate_limit_above_the_platform_ceiling_is_refused() -> None:
    with pytest.raises(ValidationError, match="cannot exceed max_rate_limit_rpm"):
        Settings(_env_file=None, default_rate_limit_rpm=700, max_rate_limit_rpm=600)


def test_production_without_a_checkpoint_key_is_refused() -> None:
    with pytest.raises(ValidationError, match="requires checkpoint_key"):
        Settings(**ready(checkpoint_key=None))


def test_production_without_a_credential_key_is_refused() -> None:
    with pytest.raises(ValidationError, match="requires credential_key"):
        Settings(**ready(credential_key=None))


def test_the_api_explorer_in_production_is_a_warning_not_a_refusal() -> None:
    assert Settings(**ready(enable_docs=True)).warnings() == [
        "The interactive API explorer is enabled in production."
    ]
    assert Settings(**ready()).warnings() == []
    # Development is where the explorer belongs; nothing to warn about.
    assert Settings(_env_file=None, env="development", enable_docs=True).warnings() == []


def test_cookies_are_secure_and_host_only_everywhere_but_development() -> None:
    staging = Settings(_env_file=None, env="staging")
    assert staging.secure_cookies
    assert staging.cookie_name("sentrara_session") == "__Host-sentrara_session"
    assert not staging.is_production
    assert Settings(**ready(training_key=KEY)).is_production


# --------------------------------------------------------------------------
# CSRF
# --------------------------------------------------------------------------


async def test_a_cross_site_fetch_is_refused_even_with_a_matching_token() -> None:
    """A browser that says the request came from another site is believed,
    before the Origin or the token is looked at."""
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app()), base_url="http://sentrara"
    ) as raw:
        await raw.get("/api/v1/auth/me")
        token = raw.cookies[csrf.COOKIE]
        refused = await raw.post(
            "/api/v1/auth/login",
            json={},
            headers={csrf.HEADER: token, "sec-fetch-site": "cross-site"},
        )
        same_site = await raw.post(
            "/api/v1/auth/login",
            json={},
            headers={csrf.HEADER: token, "sec-fetch-site": "same-origin"},
        )
    assert refused.status_code == 403
    assert refused.json()["error"]["code"] == "CSRF_FAILED"
    # Past the guard, the empty body is the route's to refuse.
    assert same_site.status_code == 422


# --------------------------------------------------------------------------
# error envelopes
# --------------------------------------------------------------------------


def test_meta_travels_in_the_envelope_and_only_when_present() -> None:
    with_meta = AppError("limit reached", meta={"limit": 5}).envelope("req-1")
    assert with_meta["error"]["meta"] == {"limit": 5}
    assert "meta" not in AppError("plain").envelope("req-1")["error"]


@pytest.mark.parametrize(("seconds", "header"), [(0.2, "1"), (1.0, "1"), (59.01, "60")])
def test_retry_after_is_whole_seconds_rounded_up_never_zero(seconds: float, header: str) -> None:
    assert RateLimited("slow down", retry_after_s=seconds).headers() == {"Retry-After": header}


def test_no_retry_after_header_without_a_wait() -> None:
    error = AppError("x")
    error.response_headers["x-sentrara-call-id"] = "c1"
    assert error.headers() == {"x-sentrara-call-id": "c1"}


# --------------------------------------------------------------------------
# logs
# --------------------------------------------------------------------------


def _line(record: logging.LogRecord) -> dict[str, object]:
    parsed: dict[str, object] = json.loads(JsonFormatter().format(record))
    return parsed


def _record(**extra: object) -> logging.LogRecord:
    record = logging.LogRecord("t", logging.INFO, __file__, 1, "message", None, None)
    record.__dict__.update(extra)
    return record


def test_deep_nesting_is_cut_off_rather_than_walked() -> None:
    deep: dict[str, object] = {"leaf": "bottom"}
    for _ in range(10):
        deep = {"next": deep}
    printed = json.dumps(_line(_record(context=deep)), ensure_ascii=False)
    assert "bottom" not in printed
    assert '"next": "…"' in printed


def test_lists_are_capped_and_their_items_still_scrubbed() -> None:
    items = [{"password": f"pw-{i}", "n": i} for i in range(30)]
    line = _line(_record(batch=items))
    batch = line["batch"]
    assert isinstance(batch, list)
    assert len(batch) == 20
    assert batch[0] == {"password": "[redacted]", "n": 0}
    assert "pw-" not in json.dumps(line)


def test_an_exception_is_logged_with_its_traceback() -> None:
    try:
        raise RuntimeError("boom")
    except RuntimeError:
        record = logging.LogRecord("t", logging.ERROR, __file__, 1, "failed", None, sys.exc_info())
    exc = _line(record)["exc"]
    assert isinstance(exc, str)
    assert "RuntimeError: boom" in exc


def test_configure_installs_one_json_handler_at_the_given_level() -> None:
    configure("warning")
    root = logging.getLogger()
    assert len(root.handlers) == 1
    assert isinstance(root.handlers[0].formatter, JsonFormatter)
    assert root.level == logging.WARNING
    assert logging.getLogger("uvicorn.access").disabled


# --------------------------------------------------------------------------
# outbound URLs
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "code"),
    [
        ("https://[::1/hook", "bad_url"),  # an unclosed IPv6 bracket
        ("https://example.com:http/hook", "bad_url"),  # a port that is not a number
        ("https://" + "a" * 64 + ".example.com/hook", "bad_url"),  # a label over 63
    ],
)
def test_a_url_that_cannot_be_parsed_is_refused_not_raised(url: str, code: str) -> None:
    with pytest.raises(outbound.Refused) as refused:
        outbound.check_url(url)
    assert refused.value.code == code


async def test_an_address_literal_needs_no_lookup_and_is_still_checked() -> None:
    target = await outbound.resolve("https://93.184.216.34/hook")
    assert target.addresses == ("93.184.216.34",)
    with pytest.raises(outbound.Refused) as refused:
        await outbound.resolve("https://10.0.0.5/hook")
    assert refused.value.code == "refused_address"


async def test_a_name_that_resolves_to_nothing_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def nothing(self: object, host: str, port: int, **kwargs: object) -> list[object]:
        return []

    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", nothing)
    with pytest.raises(outbound.Refused) as refused:
        await outbound.resolve("https://hooks.example.com/in")
    assert refused.value.code == "dns"


@pytest.fixture
def localhost_http(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(get_settings(), "outbound_allow_localhost_http", True)


@contextlib.asynccontextmanager
async def answering(reply: bytes) -> AsyncIterator[int]:
    """A local TCP server that writes `reply` to whoever connects, then hangs up."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(reply)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    try:
        yield int(server.sockets[0].getsockname()[1])
    finally:
        server.close()


async def test_nothing_listening_is_reported_as_a_connection_failure(
    localhost_http: None,
) -> None:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    sent = await outbound.post(f"http://127.0.0.1:{port}/hook", b"{}", {})
    assert (sent.status, sent.error) == (None, "connect")


async def test_a_receiver_that_does_not_speak_tls_is_reported_as_tls(
    localhost_http: None,
) -> None:
    async with answering(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n") as port:
        sent = await outbound.post(f"https://localhost:{port}/hook", b"{}", {})
    assert (sent.status, sent.error) == (None, "tls")


async def test_a_receiver_that_does_not_speak_http_is_reported_as_http(
    localhost_http: None,
) -> None:
    async with answering(b"SSH-2.0-OpenSSH_9.6\r\n\r\n") as port:
        sent = await outbound.post(f"http://127.0.0.1:{port}/hook", b"{}", {})
    assert (sent.status, sent.error) == (None, "http")


async def test_a_timeout_inside_the_client_is_reported_as_a_timeout(
    localhost_http: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The outer deadline normally ends first; this is the client's own
    timeout, which a slow TLS handshake can still raise."""

    async def slow(self: httpx.AsyncClient, request: httpx.Request, **kwargs: object) -> None:
        raise httpx.ReadTimeout("read timed out", request=request)

    monkeypatch.setattr(httpx.AsyncClient, "send", slow)
    sent = await outbound.post("http://127.0.0.1:9/hook", b"{}", {})
    assert (sent.status, sent.error) == (None, "timeout")


# --------------------------------------------------------------------------
# checkpoint signatures
# --------------------------------------------------------------------------


def test_without_a_checkpoint_key_nothing_is_signed() -> None:
    assert signing.sign(None, "ledger", "org", 1, "h") is None
    assert signing.sign_bytes(None, b"data") is None
    assert signing.public_key_hex(None) is None


def test_a_signature_verifies_only_for_what_was_signed() -> None:
    public = signing.public_key_hex(KEY)
    signature = signing.sign(KEY, "ledger", "org-a", 7, "head")
    assert signing.verify(public, signature, "ledger", "org-a", 7, "head")
    # Another organisation, another chain, or another head: refused.
    assert not signing.verify(public, signature, "ledger", "org-b", 7, "head")
    assert not signing.verify(public, signature, "audit", "org-a", 7, "head")
    assert not signing.verify(public, signature, "ledger", "org-a", 7, "other")


@pytest.mark.parametrize(
    ("public", "signature"),
    [(None, "ab"), ("ab", None), ("not-hex", "ab" * 32), ("ab" * 32, "not-hex"), ("ab", "cd")],
)
def test_a_missing_or_malformed_signature_is_false_not_an_error(
    public: str | None, signature: str | None
) -> None:
    assert signing.verify(public, signature, "ledger", "org", 1, "h") is False


def test_signing_bytes_matches_the_public_key() -> None:
    data = signing.export_material("ledger", "org", 3, "head", "2026-12-01T00:00:00Z")
    signature = signing.sign_bytes(KEY, data)
    assert signature is not None
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    public = signing.public_key_hex(KEY)
    assert public is not None
    # Raises if the signature does not cover exactly these bytes.
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(public)).verify(bytes.fromhex(signature), data)
