"""Double-submit CSRF protection for the console API.

The browser holds a readable `sentrara_csrf` cookie and the console copies it into an
`X-CSRF-Token` header on every state-changing `/api` request. Another site can
make the browser send the cookie, but it cannot read it, so it cannot produce
the matching header. SameSite=Lax on the session cookie already withholds it
from most cross-site writes; this covers what Lax does not, such as a sibling
subdomain or an older browser.

A write that carries an Origin from anywhere else is refused even with a
matching token, so a token leaked to another page is still no use there.

The gateway (`/v1`) is exempt: it authenticates with a bearer key, which a
browser never attaches on its own.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from starlette.requests import Request
from starlette.responses import Response

from app.core.config import get_settings
from app.core.crypto import constant_time_equals, mint_token

COOKIE = "sentrara_csrf"
HEADER = "x-csrf-token"
_SAFE = frozenset({"GET", "HEAD", "OPTIONS"})


def cookie_name() -> str:
    return get_settings().cookie_name(COOKIE)


def protected(request: Request) -> bool:
    return request.url.path.startswith("/api/") and request.method not in _SAFE


_DEFAULT_PORTS = {"http": 80, "https": 443}


def origin_of(url: str) -> tuple[str, str, int] | None:
    """Scheme, host and port, with the default port made explicit; None for
    anything that is not an http(s) origin ("null", a malformed value)."""
    try:
        parts = urlsplit(url)
        scheme, host = parts.scheme.lower(), (parts.hostname or "").lower()
        port = parts.port or _DEFAULT_PORTS.get(scheme)
    except ValueError:
        return None
    if scheme not in _DEFAULT_PORTS or not host or port is None:
        return None
    # An origin is scheme, host and port, nothing else.
    if parts.path or parts.query or parts.fragment or parts.username or parts.password:
        return None
    return scheme, host, port


def same_origin(request: Request) -> bool:
    """No Origin (a non-browser client, or a browser that sends none on a
    same-origin request) passes to the token check; any other origin than this
    service's own, by scheme, host and port, fails."""
    if request.headers.get("sec-fetch-site") == "cross-site":
        return False
    origin = request.headers.get("origin")
    if origin is None:
        return True
    seen = origin_of(origin)
    if seen is None:
        # "null": a sandboxed frame or a file, never the console.
        return False
    allowed = {
        origin_of(f"{request.url.scheme}://{request.headers.get('host') or ''}"),
        origin_of(get_settings().public_url),
    }
    return seen in allowed


def valid(request: Request) -> bool:
    cookie = request.cookies.get(cookie_name()) or ""
    header = request.headers.get(HEADER) or ""
    return (
        bool(cookie)
        and len(cookie) <= 128
        and constant_time_equals(cookie, header)
        and same_origin(request)
    )


def issue(response: Response, *, secure: bool) -> None:
    """A fresh token. Also called at sign-in so a token planted before it is not reused."""
    response.set_cookie(
        cookie_name(), mint_token(), httponly=False, secure=secure, samesite="lax", path="/"
    )


def already_issued(response: Response) -> bool:
    name = cookie_name()
    return any(h.startswith(f"{name}=") for h in response.headers.getlist("set-cookie"))
