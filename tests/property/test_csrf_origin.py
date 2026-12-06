"""The console's Origin check (`csrf.same_origin`): an Origin passes only if it
is this service's own origin, the request's or PUBLIC_URL's, compared as
(scheme, host, port) with the default port made explicit."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

import pytest
from hypothesis import given
from hypothesis import strategies as st
from starlette.requests import Request

from app.core import csrf
from app.core.config import get_settings

hosts = st.from_regex(r"[a-z0-9]([a-z0-9-]{0,10}[a-z0-9])?(\.[a-z]{2,6}){1,2}", fullmatch=True)
ports = st.none() | st.integers(min_value=1, max_value=65535)
schemes = st.sampled_from(("https", "http"))
DEFAULT_PORT = {"https": 443, "http": 80}

type Origin = tuple[str, str, int | None]
origins = st.tuples(schemes, hosts, ports)


def serialise(origin: Origin) -> str:
    scheme, host, port = origin
    return f"{scheme}://{host}" + (f":{port}" if port is not None else "")


def netloc(origin: Origin) -> str:
    _, host, port = origin
    return host + (f":{port}" if port is not None else "")


def normal(origin: Origin) -> tuple[str, str, int]:
    scheme, host, port = origin
    return scheme.lower(), host.lower(), port if port is not None else DEFAULT_PORT[scheme]


@contextmanager
def public_url(origin: Origin) -> Iterator[None]:
    # Settings are cached for the process; cleared on the way in and out.
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("PUBLIC_URL", serialise(origin))
        get_settings.cache_clear()
        try:
            yield
        finally:
            get_settings.cache_clear()


def request(
    origin: str | None, own: Origin, *, host: str | None = None, fetch_site: str | None = None
) -> Request:
    """A write as it reaches the service: its own scheme, its Host header."""
    headers = [(b"host", (host if host is not None else netloc(own)).encode("latin-1"))]
    if origin is not None:
        headers.append((b"origin", origin.encode("latin-1")))
    if fetch_site is not None:
        headers.append((b"sec-fetch-site", fetch_site.encode()))
    return Request(
        {
            "type": "http",
            "method": "POST",
            "scheme": own[0],
            "path": "/api/v1/policies",
            "raw_path": b"/api/v1/policies",
            "query_string": b"",
            "headers": headers,
            "server": ("sentrara", 8080),
            "client": ("203.0.113.9", 50000),
        }
    )


@given(origins, origins, origins)
def test_an_origin_passes_exactly_when_it_is_this_services_own(
    public: Origin, own: Origin, sent: Origin
) -> None:
    with public_url(public):
        passes = csrf.same_origin(request(serialise(sent), own))
    assert passes == (normal(sent) in (normal(public), normal(own)))


@given(origins, origins, st.data())
def test_letter_case_and_a_written_default_port_change_nothing(
    public: Origin, own: Origin, data: st.DataObject
) -> None:
    flips = data.draw(st.lists(st.booleans(), min_size=len(public[1]), max_size=len(public[1])))
    shouted = "".join(c.upper() if flip else c for c, flip in zip(public[1], flips, strict=True))
    explicit = (public[0], public[1], public[2] or DEFAULT_PORT[public[0]])
    with public_url(public):
        assert csrf.same_origin(request(serialise((public[0], shouted, public[2])), own))
        assert csrf.same_origin(request(serialise(explicit), own))
        assert csrf.same_origin(request(serialise(own), own, host=netloc(own).upper()))


@given(origins, st.sampled_from(("null", "", "file://", "about:blank", "sentrara.example")))
def test_opaque_or_hostless_origins_are_refused(public: Origin, sent: str) -> None:
    with public_url(public):
        assert not csrf.same_origin(request(sent, public))


@given(origins, st.none() | origins)
def test_a_cross_site_fetch_is_refused_whatever_its_origin(
    public: Origin, sent: Origin | None
) -> None:
    with public_url(public):
        origin = serialise(sent if sent is not None else public)
        assert not csrf.same_origin(request(origin, public, fetch_site="cross-site"))


@given(origins, origins)
def test_no_origin_header_is_left_to_the_token_check(public: Origin, own: Origin) -> None:
    with public_url(public):
        assert csrf.same_origin(request(None, own))


@given(origins, st.sampled_from(("ftp", "javascript", "ws", "data")))
def test_an_origin_with_another_scheme_is_refused(public: Origin, scheme: str) -> None:
    with public_url(public):
        assert not csrf.same_origin(request(serialise((scheme, public[1], public[2])), public))


@given(
    origins,
    st.sampled_from(("{o}/", "{o}/path", "{o}?q=1", "{o}#f", "//{n}", "{n}", "{s}://u@{n}")),
)
def test_a_malformed_origin_naming_the_console_is_refused(public: Origin, shape: str) -> None:
    sent = shape.format(o=serialise(public), n=netloc(public), s=public[0])
    with public_url(public):
        assert not csrf.same_origin(request(sent, public))


latin1 = st.characters(max_codepoint=0xFF, exclude_characters="\r\n\x00")


@given(
    origins,
    st.one_of(
        st.text(latin1),
        st.builds("{}://{}".format, schemes, st.text(st.sampled_from("[]:@/.a1"), max_size=8)),
    ),
)
def test_same_origin_never_raises(public: Origin, sent: str) -> None:
    with public_url(public):
        csrf.same_origin(request(sent, public))
