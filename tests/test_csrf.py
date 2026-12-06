"""Double-submit CSRF on the console API, and its absence on the gateway."""

from __future__ import annotations

import httpx
import pytest

from app.core import csrf
from app.main import create_app


@pytest.fixture
def raw() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app()), base_url="http://sentrara"
    )


async def test_a_first_visit_is_handed_a_readable_token(raw: httpx.AsyncClient) -> None:
    response = await raw.get("/api/v1/auth/me")

    assert response.status_code == 401
    cookie = next(
        h for h in response.headers.get_list("set-cookie") if h.startswith("sentrara_csrf=")
    )
    # Readable by the console's own script, which is the point of double-submit.
    assert "httponly" not in cookie.lower()
    assert "samesite=lax" in cookie.lower()


async def test_a_write_without_the_header_is_refused(raw: httpx.AsyncClient) -> None:
    await raw.get("/api/v1/auth/me")

    response = await raw.post("/api/v1/auth/login", json={})

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "CSRF_FAILED"


async def test_a_header_that_does_not_match_the_cookie_is_refused(raw: httpx.AsyncClient) -> None:
    await raw.get("/api/v1/auth/me")

    response = await raw.post("/api/v1/auth/login", json={}, headers={csrf.HEADER: "forged"})

    assert response.status_code == 403


async def test_a_write_with_no_cookie_at_all_is_refused(raw: httpx.AsyncClient) -> None:
    """An attacker's page can set the header but not read or set our cookie."""
    response = await raw.post("/api/v1/auth/login", json={}, headers={csrf.HEADER: "anything"})
    assert response.status_code == 403


async def test_a_matching_header_gets_through_to_the_route(raw: httpx.AsyncClient) -> None:
    await raw.get("/api/v1/auth/me")
    token = raw.cookies[csrf.COOKIE]

    response = await raw.post("/api/v1/auth/login", json={}, headers={csrf.HEADER: token})

    # Past the guard and refused by validation instead.
    assert response.status_code == 422


async def test_reads_need_no_token(raw: httpx.AsyncClient) -> None:
    response = await raw.get("/api/v1/auth/me")
    assert response.status_code == 401


async def test_the_gateway_is_not_subject_to_it(raw: httpx.AsyncClient) -> None:
    """`/v1` authenticates with a bearer key, which no browser sends on its own."""
    response = await raw.post("/v1/chat/completions", json={})
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "invalid_api_key"


@pytest.mark.parametrize(
    ("origin", "passes"),
    [
        ("http://sentrara", True),
        ("http://sentrara:80", True),
        ("HTTP://SENTRARA", True),
        ("https://sentrara", False),
        ("http://sentrara:8080", False),
        ("http://sentrara.evil.example", False),
        ("null", False),
        ("http://[::1", False),
        ("ftp://sentrara", False),
    ],
)
async def test_the_origin_must_be_this_one_by_scheme_host_and_port(
    raw: httpx.AsyncClient, origin: str, passes: bool
) -> None:
    await raw.get("/api/v1/auth/me")
    token = raw.cookies[csrf.COOKIE]

    response = await raw.post(
        "/api/v1/auth/login", json={}, headers={csrf.HEADER: token, "origin": origin}
    )

    assert (response.status_code == 422) is passes


def test_origins_compare_scheme_host_and_port() -> None:
    assert csrf.origin_of("https://sentrara.example") == ("https", "sentrara.example", 443)
    assert csrf.origin_of("https://sentrara.example:443") == csrf.origin_of(
        "https://sentrara.example"
    )
    assert csrf.origin_of("http://sentrara.example") != csrf.origin_of("https://sentrara.example")
    assert csrf.origin_of("https://sentrara.example:8443") == ("https", "sentrara.example", 8443)
    assert csrf.origin_of("null") is None
    assert csrf.origin_of("https://sentrara.example:99999") is None
