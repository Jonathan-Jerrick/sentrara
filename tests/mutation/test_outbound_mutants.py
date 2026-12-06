"""Posting to a company's URL, seen from the wire: the exact refusal for every
bad URL, the request that leaves (pinned address, Host, SNI, headers), no
environment proxy, how much of the answer is read, and how failures are named.

The network is replaced at httpx's transport class, so the real client still
decides timeouts, redirects and proxies."""

from __future__ import annotations

import asyncio
import socket
import ssl
from collections.abc import AsyncIterator, Callable
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from app.core import outbound
from app.core.config import get_settings

PUBLIC = "93.184.216.34"


@pytest.fixture
def localhost_http(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(get_settings(), "outbound_allow_localhost_http", True)


def resolving_to(monkeypatch: pytest.MonkeyPatch, *addresses: str) -> None:
    async def fake(self: Any, host: str, port: int, **kwargs: Any) -> list[Any]:
        family = {True: socket.AF_INET6, False: socket.AF_INET}
        return [(family[":" in a], socket.SOCK_STREAM, 6, "", (a, port)) for a in addresses]

    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", fake)


Answer = Callable[[httpx.Request], httpx.Response]


def network(monkeypatch: pytest.MonkeyPatch, answer: Answer) -> list[httpx.Request]:
    """Every transport the client builds answers with `answer`; one built for a
    proxy fails, as a proxy that should never be used would."""
    sent: list[httpx.Request] = []

    class Transport(httpx.AsyncBaseTransport):
        def __init__(self, *args: Any, proxy: Any = None, **kwargs: Any) -> None:
            self.proxy = proxy

        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            if self.proxy is not None:
                raise httpx.ConnectError("went through a proxy", request=request)
            sent.append(request)
            return answer(request)

    monkeypatch.setattr(httpx._client, "AsyncHTTPTransport", Transport)
    return sent


def ok(request: httpx.Request) -> httpx.Response:
    # Unread, as a real network answer is.
    return httpx.Response(204, stream=httpx.ByteStream(b""))


# --------------------------------------------------------------------------
# refusals
# --------------------------------------------------------------------------

BAD_URL = "bad_url"


@pytest.mark.parametrize(
    ("url", "code", "message"),
    [
        pytest.param("https://[::1/x", BAD_URL, "That is not a valid URL.", id="unparseable"),
        pytest.param("https:///x", BAD_URL, "The URL needs a host.", id="no-host"),
        pytest.param(
            "https://" + "a" * 64 + ".com/x", BAD_URL, "That host name is not valid.", id="label"
        ),
        pytest.param(
            "https://user@example.com/x",
            BAD_URL,
            "The URL may not carry a username or password.",
            id="username",
        ),
        pytest.param(
            "http://example.com/x", "not_https", "Only https URLs are allowed.", id="http"
        ),
        pytest.param("ftp://example.com/x", "not_https", "Only https URLs are allowed.", id="ftp"),
        pytest.param(
            "https://example.com:abc/x", BAD_URL, "The URL's port is not a number.", id="port-text"
        ),
        pytest.param(
            "https://example.com:22/x",
            "bad_port",
            "Only ports 443 and 8443 are allowed.",
            id="port-22",
        ),
    ],
)
async def test_each_bad_url_is_refused_with_its_code_and_reason(
    url: str, code: str, message: str
) -> None:
    # The code goes into the delivery log and the reason to the console, as they are.
    with pytest.raises(outbound.Refused) as refused:
        await outbound.resolve(url)
    assert (refused.value.code, str(refused.value)) == (code, message)


async def test_a_name_with_no_answer_and_a_private_answer_are_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    resolving_to(monkeypatch)
    with pytest.raises(outbound.Refused) as nothing:
        await outbound.resolve("https://hooks.example.com/x")
    assert (nothing.value.code, str(nothing.value)) == ("dns", "The host name does not resolve.")

    async def fail(self: Any, *args: Any, **kwargs: Any) -> list[Any]:
        raise socket.gaierror("no such host")

    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", fail)
    with pytest.raises(outbound.Refused) as lookup:
        await outbound.resolve("https://hooks.example.com/x")
    assert str(lookup.value) == "The host name does not resolve."

    resolving_to(monkeypatch, "10.0.0.5")
    with pytest.raises(outbound.Refused) as private:
        await outbound.resolve("https://hooks.example.com/x")
    assert str(private.value) == "That address is private, local or reserved, so it is refused."


async def test_the_localhost_allowance_covers_localhost_and_nothing_else(
    localhost_http: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert outbound.check_url("http://LocalHost/x") == ("http", "localhost", 80, True)
    with pytest.raises(outbound.Refused) as port:
        outbound.check_url("https://example.com:22/x")
    assert port.value.code == "bad_port"
    # Loopback is let through, but every other answer is still checked.
    resolving_to(monkeypatch, "127.0.0.1", "192.168.1.5")
    with pytest.raises(outbound.Refused) as private:
        await outbound.resolve("http://localhost:8000/x")
    assert private.value.code == "refused_address"


# --------------------------------------------------------------------------
# the request that leaves
# --------------------------------------------------------------------------


async def test_the_request_goes_to_the_checked_address_under_the_hostname(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    resolving_to(monkeypatch, PUBLIC)
    sent = network(monkeypatch, ok)
    result = await outbound.post("https://hooks.example.com/in?x=1", b'{"a":1}', {"X-Sig": "s"})
    assert result.status == 204
    assert result.ok
    assert isinstance(result.latency_ms, int)
    (request,) = sent
    assert request.method == "POST"
    assert str(request.url) == f"https://{PUBLIC}/in?x=1"
    assert request.headers["host"] == "hooks.example.com"
    assert request.headers["content-type"] == "application/json"
    assert request.headers["user-agent"] == "Sentrara-Webhooks/1"
    assert request.headers["x-sig"] == "s"
    assert request.content == b'{"a":1}'
    # TLS is checked against the name, not the pinned address.
    assert request.extensions["sni_hostname"] == "hooks.example.com"


async def test_another_port_is_named_in_host_and_a_bare_url_posts_to_root(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    resolving_to(monkeypatch, "2606:2800:220:1::1")
    sent = network(monkeypatch, ok)
    await outbound.post("https://hooks.example.com:8443", b"{}", {})
    (request,) = sent
    assert str(request.url) == "https://[2606:2800:220:1::1]:8443/"
    assert request.headers["host"] == "hooks.example.com:8443"


async def test_plain_http_to_localhost_names_no_port(
    localhost_http: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    resolving_to(monkeypatch, "127.0.0.1")
    sent = network(monkeypatch, ok)
    await outbound.post("http://localhost/in", b"{}", {})
    assert sent[0].headers["host"] == "localhost"


async def test_a_proxy_in_the_environment_is_never_used(monkeypatch: pytest.MonkeyPatch) -> None:
    resolving_to(monkeypatch, PUBLIC)
    network(monkeypatch, ok)
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    result = await outbound.post("https://hooks.example.com/in", b"{}", {})
    assert (result.status, result.error) == (204, None)


@pytest.mark.parametrize(("size", "pulled"), [(4095, 2), (4096, 1), (1024, 4)])
async def test_reading_stops_once_four_kilobytes_have_arrived(
    size: int, pulled: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    resolving_to(monkeypatch, PUBLIC)
    produced: list[int] = []

    async def endless() -> AsyncIterator[bytes]:
        for _ in range(50):
            produced.append(size)
            yield b"x" * size

    network(monkeypatch, lambda request: httpx.Response(200, content=endless()))
    await outbound.post("https://hooks.example.com/in", b"{}", {})
    assert len(produced) == pulled


def failing(error: Exception) -> Answer:
    def answer(request: httpx.Request) -> httpx.Response:
        raise error

    return answer


def tls_error() -> httpx.ConnectError:
    try:
        raise httpx.ConnectError("handshake failed") from ssl.SSLError("bad certificate")
    except httpx.ConnectError as error:
        return error


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (httpx.ReadTimeout("slow"), "timeout"),
        (tls_error(), "tls"),
        (httpx.ConnectError("refused"), "connect"),
        (httpx.RemoteProtocolError("garbled"), "http"),
    ],
)
async def test_each_failure_is_named_and_timed(
    error: Exception, code: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    resolving_to(monkeypatch, PUBLIC)
    network(monkeypatch, failing(error))
    result = await outbound.post("https://hooks.example.com/in", b"{}", {})
    assert (result.status, result.error) == (None, code)
    assert isinstance(result.latency_ms, int)


async def test_latency_is_reported_in_milliseconds(monkeypatch: pytest.MonkeyPatch) -> None:
    ticks = iter([100.0, 102.0])
    monkeypatch.setattr(outbound, "time", SimpleNamespace(perf_counter=lambda: next(ticks)))
    result = await outbound.post("http://example.com/x", b"{}", {})
    assert (result.status, result.latency_ms, result.error) == (None, 2000, "not_https")
