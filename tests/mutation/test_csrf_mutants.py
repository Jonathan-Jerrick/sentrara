"""The CSRF cookie as a browser receives it, the token's length limit, and the
origins that are not origins."""

from __future__ import annotations

import pytest
from starlette.requests import Request
from starlette.responses import Response

from app.core import csrf


def request(cookie: str | None, header: str | None) -> Request:
    headers: list[tuple[bytes, bytes]] = [(b"host", b"sentrara")]
    if cookie is not None:
        headers.append((b"cookie", f"{csrf.cookie_name()}={cookie}".encode()))
    if header is not None:
        headers.append((csrf.HEADER.encode(), header.encode()))
    scope = {
        "type": "http",
        "method": "POST",
        "scheme": "http",
        "path": "/api/v1/x",
        "query_string": b"",
        "headers": headers,
        "server": ("sentrara", 80),
    }
    return Request(scope)


def issued(*, secure: bool) -> str:
    response = Response()
    csrf.issue(response, secure=secure)
    (cookie,) = response.headers.getlist("set-cookie")
    return cookie


def token_of(cookie: str) -> str:
    return cookie.split(";", 1)[0].split("=", 1)[1]


def test_each_issued_token_is_long_random_and_fresh() -> None:
    first, second = token_of(issued(secure=False)), token_of(issued(secure=False))
    assert len(first) >= 40
    assert first != second


def test_the_cookie_is_secure_when_asked_and_covers_the_whole_site() -> None:
    attributes = [part.strip().lower() for part in issued(secure=True).split(";")]
    assert "secure" in attributes
    assert "path=/" in attributes
    # Readable by the console's script: double-submit depends on it.
    assert "httponly" not in attributes


def test_a_response_knows_whether_it_already_carries_a_token() -> None:
    response = Response()
    assert csrf.already_issued(response) is False
    response.set_cookie("other", "x")
    assert csrf.already_issued(response) is False
    csrf.issue(response, secure=False)
    assert csrf.already_issued(response) is True


@pytest.mark.parametrize(("length", "accepted"), [(128, True), (129, False)])
def test_a_token_up_to_128_characters_is_accepted(length: int, accepted: bool) -> None:
    token = "a" * length
    assert csrf.valid(request(token, token)) is accepted


@pytest.mark.parametrize(
    "value",
    [
        "https://",  # no host
        "ftp://example.com:21",  # a port, but not a web scheme
    ],
)
def test_a_value_without_a_host_or_web_scheme_is_no_origin(value: str) -> None:
    assert csrf.origin_of(value) is None
