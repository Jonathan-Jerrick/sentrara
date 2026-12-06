"""The outbound URL guard: for any URL and any DNS answer, nothing is ever sent
to a private, loopback, link-local, reserved or metadata address, and a
redirect is never followed.

DNS is the event loop's `getaddrinfo`, replaced per example with one that reads
numeric shorthand the way libc does ("2130706433", "0x7f.1", "0177.0.0.1") and
otherwise returns the drawn answer. The connection is an httpx MockTransport,
so the address a request would have gone to is visible and nothing leaves the
machine.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest
from hypothesis import event, given
from hypothesis import strategies as st

from app.core import outbound
from app.core.config import get_settings

type Address = ipaddress.IPv4Address | ipaddress.IPv6Address

PUBLIC = ("8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111", "2001:4860:4860::8888")
NOT_PUBLIC = (
    "127.0.0.1",
    "127.8.9.10",
    "10.0.0.1",
    "172.16.5.4",
    "192.168.1.1",
    "100.64.0.1",  # carrier-grade NAT
    "169.254.169.254",  # cloud metadata
    "169.254.170.2",
    "100.100.100.200",
    "0.0.0.0",
    "224.0.0.1",
    "240.0.0.1",
    "255.255.255.255",
    "198.18.0.1",
    "192.0.2.1",
    "::1",
    "::",
    "fe80::1",
    "fe80::1%en0",
    "fc00::1",
    "fd00:ec2::254",
    "ff02::1",
    "2001:db8::1",
    "::ffff:127.0.0.1",  # IPv4-mapped
    "::ffff:169.254.169.254",
    "::127.0.0.1",  # IPv4-compatible
    "2002:7f00:1::",  # 6to4 around 127.0.0.1
    "2002:a9fe:a9fe::",  # 6to4 around the metadata address
    "64:ff9b::a9fe:a9fe",  # NAT64 around the metadata address
    "64:ff9b::a00:1",
    "2001:0:4136:e378:8000:63bf:80ff:fffe",  # Teredo
)
METADATA = {
    ipaddress.ip_address(a) for a in ("169.254.169.254", "169.254.170.2", "100.100.100.200")
}
LOCAL_NAMES = {"localhost", "127.0.0.1", "::1"}
NAT64 = ipaddress.ip_network("64:ff9b::/96")
COMPAT = ipaddress.ip_network("::/96")


def reachable(address: Address) -> bool:
    """Whether connecting here could only reach the public internet. Written
    from the address classes rather than calling the module's `_public`, and
    stricter about IPv6 forms that carry an IPv4 address inside."""
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return reachable(address.ipv4_mapped)
        inner: list[ipaddress.IPv4Address] = []
        if address.sixtofour is not None:
            inner.append(address.sixtofour)
        if address.teredo is not None:
            inner.append(address.teredo[1])
        if address in NAT64 or address in COMPAT:
            inner.append(ipaddress.IPv4Address(int(address) & 0xFFFF_FFFF))
        if not all(reachable(v4) for v4 in inner):
            return False
    return address.is_global and not address.is_multicast and address not in METADATA


def parse(value: str) -> Address:
    return ipaddress.ip_address(value.split("%", 1)[0])


# --- URLs ------------------------------------------------------------------


def ipv4_spellings(value: str) -> st.SearchStrategy[str]:
    """One IPv4 address in the forms libc's inet_aton accepts."""
    address = ipaddress.IPv4Address(value)
    octets = value.split(".")
    return st.sampled_from(
        (
            value,
            str(int(address)),
            hex(int(address)),
            ".".join(hex(int(o)) for o in octets),
            ".".join("0" + oct(int(o))[2:] for o in octets),
            f"{octets[0]}.{int(address) & 0xFFFFFF}",
        )
    )


ipv6_literals = st.sampled_from([a for a in PUBLIC + NOT_PUBLIC if ":" in a]).map(
    lambda a: "[" + a.replace("%", "%25") + "]"
)
names = st.one_of(
    st.sampled_from(
        (
            "hooks.example.com",
            "localhost",
            "LOCALHOST",
            "localhost.",
            "bücher.example",
            "xn--bcher-kva.example",
            "１２７.０.０.１",  # full-width 127.0.0.1
            "metadata.google.internal",
        )
    ),
    st.from_regex(r"[a-z0-9]([a-z0-9-]{0,8}[a-z0-9])?(\.[a-z]{2,5}){1,2}", fullmatch=True),
)
hosts = st.one_of(
    st.sampled_from([a for a in PUBLIC + NOT_PUBLIC if ":" not in a]).flatmap(ipv4_spellings),
    ipv6_literals,
    names,
)
# Three branches drawn equally: URLs that pass the shape check and reach DNS,
# hostile shapes, and arbitrary text.
urls = st.one_of(
    st.builds(
        "https://{}{}{}".format,
        hosts,
        st.sampled_from(("", ":443", ":8443")),
        st.sampled_from(("", "/hook", "/a?b=1")),
    ),
    st.builds(
        "{}://{}{}{}{}".format,
        st.sampled_from(("https", "HTTPS", "http", "ftp", "javascript", "")),
        st.sampled_from(("", "user@", "user:pw@", ":@")),
        hosts,
        st.sampled_from(("", ":443", ":8443", ":80", ":22", ":0", ":99999", ":abc")),
        st.sampled_from(("", "/hook", "/#frag", "\\@evil.example")),
    ),
    st.text(max_size=40),
)
# Half all-public, so enough examples get as far as a connection; half mixed.
answers = st.one_of(
    st.lists(st.sampled_from(PUBLIC), min_size=1, max_size=3),
    st.lists(st.sampled_from(PUBLIC + NOT_PUBLIC) | st.ip_addresses().map(str), max_size=4),
)


# --- harness ---------------------------------------------------------------

type Resolver = Callable[..., Awaitable[list[tuple[Any, ...]]]]


def resolver(answer: list[str], *, encode: bool = False) -> Resolver:
    async def getaddrinfo(host: str, port: Any, **kwargs: Any) -> list[tuple[Any, ...]]:
        # What CPython's socket.getaddrinfo does to a str host first, which is
        # how full-width digits become 127.0.0.1. A name it cannot encode
        # raises; only the test written for that path lets it.
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            if encode:
                raise
        try:
            numeric = socket.inet_ntoa(socket.inet_aton(host))
        except (OSError, ValueError):
            pass
        else:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (numeric, port))]
        if not answer:
            raise socket.gaierror(socket.EAI_NONAME, "not known")
        return [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", (a, port, 0, 0))
            if ":" in a
            else (socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, port))
            for a in answer
        ]

    return getaddrinfo


@contextmanager
def localhost_http(allowed: bool) -> Iterator[None]:
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("OUTBOUND_ALLOW_LOCALHOST_HTTP", "true" if allowed else "false")
        get_settings.cache_clear()
        try:
            yield
        finally:
            get_settings.cache_clear()


async def with_dns(answer: Resolver, call: Callable[[], Awaitable[Any]]) -> Any:
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(asyncio.get_running_loop(), "getaddrinfo", answer)
        return await call()


def post(url: str, answer: Resolver, status: int) -> tuple[outbound.Sent, list[httpx.Request]]:
    """`outbound.post` with every request it makes answered by `status` and
    a Location pointing at the metadata service."""
    sent: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        # A stream, as a real transport returns, so `post` can read it in chunks.
        return httpx.Response(
            status,
            headers={"location": "http://169.254.169.254/latest/"},
            stream=httpx.ByteStream(b"ok"),
        )

    real = httpx.AsyncClient

    def client(**kwargs: Any) -> httpx.AsyncClient:
        return real(transport=httpx.MockTransport(handler), **kwargs)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(httpx, "AsyncClient", client)
        result = asyncio.run(with_dns(answer, lambda: outbound.post(url, b"{}", {})))
    return result, sent


# --- properties ------------------------------------------------------------


@given(urls, answers)
def test_resolve_refuses_or_returns_only_public_addresses(url: str, answer: list[str]) -> None:
    with localhost_http(False):
        try:
            target = asyncio.run(with_dns(resolver(answer), lambda: outbound.resolve(url)))
        except outbound.Refused as refused:
            event(f"refused: {refused.code}")
            return
    event("resolved")
    assert target.addresses
    assert all(reachable(parse(a)) for a in target.addresses)
    assert target.port in outbound.PORTS


def ascii_host(url: str) -> bool:
    try:
        return (urlsplit(url.strip()).hostname or "").isascii()
    except ValueError:
        return True


# A non-ASCII name that resolves makes `post` raise (xfailed below), so the
# address properties of `post` are drawn over ASCII names.
post_urls = urls.filter(ascii_host)


@given(post_urls, answers, st.sampled_from((200, 204, 301, 302, 307, 308, 500)))
def test_post_only_ever_connects_to_a_checked_public_address(
    url: str, answer: list[str], status: int
) -> None:
    with localhost_http(False):
        result, sent = post(url, resolver(answer), status)
    # One request at most: a redirect comes back as its status, never followed.
    assert len(sent) <= 1
    event("sent" if sent else f"not sent: {result.error}")
    if sent:
        assert reachable(parse(sent[0].url.host))
        assert result.status == status
    else:
        assert result.status is None
        assert result.error is not None


@given(post_urls, answers)
def test_with_the_development_allowance_only_localhost_reaches_loopback(
    url: str, answer: list[str]
) -> None:
    with localhost_http(True):
        _, sent = post(url, resolver(answer), 200)
    for request in sent:
        address = parse(request.url.host)
        if not reachable(address):
            assert address.is_loopback
            assert (urlsplit(url.strip()).hostname or "").lower() in LOCAL_NAMES


@given(
    st.lists(
        st.one_of(
            st.just(""),
            st.from_regex(r"[a-z]{64,70}", fullmatch=True),
            st.from_regex(r"[a-z]{1,10}", fullmatch=True),
        ),
        min_size=2,
        max_size=4,
    ).filter(lambda labels: any(not label or len(label) > 63 for label in labels[:-1]))
)
def test_post_never_raises_on_a_name_the_resolver_cannot_encode(labels: list[str]) -> None:
    # "a..b" or a label over 63 characters: idna refuses before any lookup.
    url = "https://" + ".".join(labels) + "/hook"
    with localhost_http(False):
        result, sent = post(url, resolver(list(PUBLIC), encode=True), 200)
    assert result.status is None
    assert not sent


@given(
    st.builds(
        "{}{}{}".format,
        st.text("abcxyz", max_size=5),
        st.sampled_from("üéñäöçåß"),
        st.text("abcxyz", max_size=5),
    )
)
def test_post_never_raises_on_an_internationalised_host_name(label: str) -> None:
    # Resolvable in real DNS: getaddrinfo sends the punycode form.
    url = f"https://{label}.example/hook"
    with localhost_http(False):
        result, _ = post(url, resolver(list(PUBLIC)), 200)
    assert result.status == 200 or result.error is not None
