"""Posting to a URL a company gave us: every refusal, the pinned connection, and
what a receiver gets."""

from __future__ import annotations

import asyncio
import socket
import time
from collections.abc import AsyncIterator, Callable
from typing import Any

import pytest

from app.core import outbound
from app.core.config import get_settings


@pytest.fixture
def localhost_http(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(get_settings(), "outbound_allow_localhost_http", True)


def resolving_to(monkeypatch: pytest.MonkeyPatch, *addresses: str) -> None:
    """Make every host name resolve to these addresses."""

    async def fake(self: Any, host: str, port: int, **kwargs: Any) -> list[Any]:
        family = socket.AF_INET6
        return [
            (socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, port))
            for a in addresses
        ] or [(family, socket.SOCK_STREAM, 6, "", ("", port))]

    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", fake)


@pytest.mark.parametrize(
    ("url", "code"),
    [
        ("http://example.com/hook", "not_https"),
        ("ftp://example.com/hook", "not_https"),
        ("https://user:pass@example.com/hook", "bad_url"),
        ("https:///no-host", "bad_url"),
        ("http://127.0.0.1:9000/hook", "not_https"),
        ("https://example.com:22/hook", "bad_port"),
        ("https://example.com:8080/hook", "bad_port"),
        ("https://example.com:6379/hook", "bad_port"),
    ],
)
async def test_a_url_of_the_wrong_shape_is_refused(url: str, code: str) -> None:
    with pytest.raises(outbound.Refused) as refused:
        await outbound.resolve(url)
    assert refused.value.code == code


@pytest.mark.parametrize(
    "address",
    [
        "10.0.0.5",  # private
        "172.16.3.4",
        "192.168.1.10",
        "127.0.0.1",  # loopback
        "::1",
        "169.254.10.10",  # link-local
        "fe80::1",
        "169.254.169.254",  # cloud metadata
        "fd00:ec2::254",
        "100.100.100.200",
        "224.0.0.1",  # multicast
        "ff02::1",
        "0.0.0.0",  # unspecified
        "100.64.0.1",  # carrier-grade NAT
        "240.0.0.1",  # reserved
        "::ffff:10.0.0.5",  # an IPv4-mapped private address
        "fc00::1",  # unique local
    ],
)
async def test_every_private_local_or_reserved_address_is_refused(
    monkeypatch: pytest.MonkeyPatch, address: str
) -> None:
    resolving_to(monkeypatch, address)
    with pytest.raises(outbound.Refused) as refused:
        await outbound.resolve("https://hooks.example.com/x")
    assert refused.value.code == "refused_address"
    # Written as an address literal, the same.
    literal = f"[{address}]" if ":" in address else address
    with pytest.raises(outbound.Refused):
        await outbound.resolve(f"https://{literal}/x")


async def test_one_private_answer_among_public_ones_is_enough_to_refuse(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    resolving_to(monkeypatch, "93.184.216.34", "10.1.2.3")
    with pytest.raises(outbound.Refused):
        await outbound.resolve("https://rebinding.example.com/x")


async def test_a_host_that_does_not_resolve_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fail(self: Any, *args: Any, **kwargs: Any) -> list[Any]:
        raise socket.gaierror("no such host")

    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", fail)
    with pytest.raises(outbound.Refused) as refused:
        await outbound.resolve("https://nowhere.invalid/x")
    assert refused.value.code == "dns"


async def test_a_public_address_passes_and_the_connection_is_pinned_to_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    resolving_to(monkeypatch, "93.184.216.34")
    assert (await outbound.resolve("https://hooks.example.com/in")).port == 443
    target = await outbound.resolve("https://hooks.example.com:8443/in?x=1")
    assert target.addresses == ("93.184.216.34",)
    assert outbound._pinned(target, "93.184.216.34") == "https://93.184.216.34:8443/in?x=1"
    assert outbound._pinned(target, "2606:2800::1") == "https://[2606:2800::1]:8443/in?x=1"


async def test_post_never_raises_and_reports_the_refusal() -> None:
    sent = await outbound.post("http://example.com/x", b"{}", {})
    assert not sent.ok
    assert sent.error == "not_https"
    assert sent.status is None


# --------------------------------------------------------------------------
# a real receiver on localhost, with the development allowance
# --------------------------------------------------------------------------

Handler = Callable[[bytes], tuple[int, bytes, dict[str, str]]]


@pytest.fixture
async def receiver() -> AsyncIterator[tuple[list[dict[str, Any]], Callable[[Handler], None], int]]:
    """A minimal HTTP/1.1 server. Records each request; answers as told."""
    seen: list[dict[str, Any]] = []
    answer: dict[str, Handler] = {"h": lambda body: (200, b"ok", {})}

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        head = await reader.readuntil(b"\r\n\r\n")
        lines = head.decode().split("\r\n")
        headers = {
            k.lower(): v.strip() for k, _, v in (line.partition(":") for line in lines[1:] if line)
        }
        body = await reader.readexactly(int(headers.get("content-length", "0")))
        seen.append({"line": lines[0], "headers": headers, "body": body})
        status, payload, extra = answer["h"](body)
        if status == 0:
            await asyncio.sleep(10)
            return
        more = "".join(f"{k}: {v}\r\n" for k, v in extra.items())
        writer.write(
            f"HTTP/1.1 {status} X\r\nContent-Length: {len(payload)}\r\n{more}\r\n".encode()
            + payload
        )
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    yield seen, lambda handler: answer.__setitem__("h", handler), port
    server.close()


async def test_a_post_reaches_a_local_receiver_only_with_the_allowance(
    localhost_http: None, receiver: Any
) -> None:
    seen, _, port = receiver
    sent = await outbound.post(f"http://127.0.0.1:{port}/hook", b'{"a":1}', {"X-Test": "1"})
    assert sent.ok
    assert sent.status == 200
    assert seen[0]["body"] == b'{"a":1}'
    assert seen[0]["headers"]["x-test"] == "1"
    assert seen[0]["headers"]["user-agent"].startswith("Sentrara-Webhooks")


async def test_a_redirect_is_not_followed(localhost_http: None, receiver: Any) -> None:
    seen, answer, port = receiver
    answer(lambda body: (302, b"", {"Location": "http://169.254.169.254/latest/meta-data"}))
    sent = await outbound.post(f"http://127.0.0.1:{port}/hook", b"{}", {})
    assert sent.status == 302
    assert not sent.ok
    assert len(seen) == 1


async def test_a_slow_receiver_times_out(
    localhost_http: None, receiver: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, answer, port = receiver
    answer(lambda body: (0, b"", {}))
    monkeypatch.setattr(outbound, "TIMEOUT_S", 0.3)
    sent = await outbound.post(f"http://127.0.0.1:{port}/hook", b"{}", {})
    assert sent.error == "timeout"
    assert sent.latency_ms < 2000


async def test_only_a_few_kilobytes_of_an_answer_are_read(
    localhost_http: None, receiver: Any
) -> None:
    _, answer, port = receiver
    answer(lambda body: (200, b"x" * 5_000_000, {}))
    sent = await outbound.post(f"http://127.0.0.1:{port}/hook", b"{}", {})
    assert sent.ok


def test_the_allowance_is_refused_in_production(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.core.config import Settings
    from tests.production import ready

    with pytest.raises(ValueError, match="outbound_allow_localhost_http"):
        Settings(**ready(outbound_allow_localhost_http=True))


async def test_a_slow_name_lookup_counts_against_the_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def slow(url: str) -> outbound.Target:
        await asyncio.sleep(3)
        raise AssertionError("the deadline should have ended this")

    monkeypatch.setattr(outbound, "resolve", slow)
    monkeypatch.setattr(outbound, "TIMEOUT_S", 0.2)
    started = time.perf_counter()
    sent = await outbound.post("https://hooks.example.com/x", b"{}", {})
    assert sent.error == "timeout"
    assert time.perf_counter() - started < 1
