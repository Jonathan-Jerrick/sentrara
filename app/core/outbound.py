"""Posting to a URL a company gave us: webhooks and Slack or Discord alerts.

The URL is hostile until checked. https only (plain http only to localhost, and
only with the development allowance). The host is resolved here and every
address it resolves to must be public: no private, loopback, link-local,
multicast, reserved or cloud-metadata address. The connection then goes to the
address that was checked, with the hostname kept for TLS, so a second DNS
answer cannot swap in an internal one (DNS rebinding). No redirects, a 5 s
limit, and only a few kilobytes of the answer are read, then dropped.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

import httpx

from app.core.config import get_settings

TIMEOUT_S = 5.0
READ_LIMIT = 4096
# Cloud metadata services, refused whatever else is true of the address.
_METADATA = frozenset(
    ipaddress.ip_address(a)
    for a in ("169.254.169.254", "169.254.170.2", "100.100.100.200", "fd00:ec2::254")
)
_LOCAL_NAMES = frozenset({"localhost", "127.0.0.1", "::1"})
PORTS = frozenset({443, 8443})


class Refused(ValueError):
    """The URL may not be posted to. `code` is what the delivery log records."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class Target:
    url: str
    host: str
    port: int
    addresses: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Sent:
    status: int | None
    latency_ms: int
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.status is not None and 200 <= self.status < 300


def _public(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return not (
        address in _METADATA
        or address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
        or not address.is_global
    )


def _ascii(host: str) -> str:
    """The name as DNS and the Host header carry it (punycode); an IP literal as is."""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        try:
            return host.encode("idna").decode("ascii")
        except UnicodeError:
            # An empty label or one over 63 characters: no such name can exist.
            raise Refused("bad_url", "That host name is not valid.") from None
    return host


def check_url(url: str) -> tuple[str, str, int, bool]:
    """Shape only, before any lookup: scheme, no credentials, a host."""
    try:
        parts = urlsplit(url.strip())
        host = (parts.hostname or "").lower()
    except ValueError:
        # An unclosed IPv6 bracket or a bad port raises here; refused, not a 500.
        raise Refused("bad_url", "That is not a valid URL.") from None
    if not host:
        raise Refused("bad_url", "The URL needs a host.")
    host = _ascii(host)
    if parts.username or parts.password:
        raise Refused("bad_url", "The URL may not carry a username or password.")
    local = host in _LOCAL_NAMES
    if parts.scheme == "http":
        if not (local and get_settings().outbound_allow_localhost_http):
            raise Refused("not_https", "Only https URLs are allowed.")
    elif parts.scheme != "https":
        raise Refused("not_https", "Only https URLs are allowed.")
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        raise Refused("bad_url", "The URL's port is not a number.") from None
    # Other ports reach services that were never meant to take a POST from us.
    if port not in PORTS and not (local and get_settings().outbound_allow_localhost_http):
        raise Refused("bad_port", "Only ports 443 and 8443 are allowed.")
    return parts.scheme, host, port, local


def _tls(exc: BaseException) -> bool:
    """Whether a failed connection was the TLS handshake: httpx wraps httpcore's
    error, which wraps the `ssl.SSLError`, so the whole chain is searched."""
    seen: BaseException | None = exc
    for _ in range(8):  # a chain can, in principle, loop
        if seen is None:
            return False
        if isinstance(seen, ssl.SSLError):
            return True
        seen = seen.__cause__ or seen.__context__
    return False


async def resolve(url: str) -> Target:
    """Every address the host resolves to, each one checked."""
    _, host, port, local = check_url(url)
    try:
        literal = ipaddress.ip_address(host)
        found: list[str] = [str(literal)]
    except ValueError:
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(
                host, port, type=socket.SOCK_STREAM
            )
        except OSError:
            raise Refused("dns", "The host name does not resolve.") from None
        found = sorted({str(info[4][0]) for info in infos})
    if not found:
        raise Refused("dns", "The host name does not resolve.")
    allowance = local and get_settings().outbound_allow_localhost_http
    for value in found:
        address = ipaddress.ip_address(value.split("%", 1)[0])
        if allowance and address.is_loopback:
            continue
        if not _public(address):
            raise Refused(
                "refused_address", "That address is private, local or reserved, so it is refused."
            )
    return Target(url=url.strip(), host=host, port=port, addresses=tuple(found))


def _pinned(target: Target, address: str) -> str:
    """The URL with the checked address in place of the host name."""
    parts = urlsplit(target.url)
    shown = f"[{address}]" if ":" in address else address
    netloc = f"{shown}:{parts.port}" if parts.port else shown
    return urlunsplit((parts.scheme, netloc, parts.path or "/", parts.query, ""))


async def post(url: str, body: bytes, headers: dict[str, str]) -> Sent:
    """POST once. Never raises: a refusal or a failure comes back as an error code.
    One deadline covers the name lookup as well as the request."""
    started = time.perf_counter()

    def took() -> int:
        return int((time.perf_counter() - started) * 1000)

    try:
        async with asyncio.timeout(TIMEOUT_S):
            return await _post(url, body, headers, took)
    except TimeoutError:
        return Sent(None, took(), "timeout")


async def _post(url: str, body: bytes, headers: dict[str, str], took: Callable[[], int]) -> Sent:
    try:
        target = await resolve(url)
    except Refused as refused:
        return Sent(None, took(), refused.code)
    request_headers = {
        **headers,
        "Host": target.host if target.port in (80, 443) else f"{target.host}:{target.port}",
        "Content-Type": "application/json",
        "User-Agent": "Sentrara-Webhooks/1",
    }
    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(TIMEOUT_S), follow_redirects=False, trust_env=False
        ) as client:
            request = client.build_request(
                "POST",
                _pinned(target, target.addresses[0]),
                content=body,
                headers=request_headers,
                extensions={"sni_hostname": target.host},
            )
            response = await client.send(request, stream=True)
            try:
                read = 0
                async for chunk in response.aiter_raw():
                    read += len(chunk)
                    if read >= READ_LIMIT:
                        break
            finally:
                await response.aclose()
        return Sent(response.status_code, took())
    except httpx.TimeoutException:
        return Sent(None, took(), "timeout")
    except httpx.ConnectError as exc:
        return Sent(None, took(), "tls" if _tls(exc) else "connect")
    except httpx.HTTPError:
        return Sent(None, took(), "http")
