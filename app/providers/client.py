"""The pooled HTTP client every upstream call goes out on.

One client for the process. A client per request would open a new TCP and TLS
connection to the provider every time, which costs more latency than everything
else this gateway does put together.

``verify_key`` lives here rather than in the gateway because "does this pasted
key work" is a question about a provider, not about proxying. Keeping it here is
what lets ``identity`` check a key at connection time without importing the
gateway, which would point the dependency backwards.
"""

from __future__ import annotations

from dataclasses import dataclass

import httpx

from app.core.config import get_settings
from app.providers.registry import Provider

_singleton: httpx.AsyncClient | None = None


def client() -> httpx.AsyncClient:
    global _singleton
    if _singleton is None:
        settings = get_settings()
        _singleton = httpx.AsyncClient(
            timeout=httpx.Timeout(
                settings.upstream_timeout_s, connect=settings.upstream_connect_timeout_s
            ),
            limits=httpx.Limits(max_connections=settings.max_concurrent_upstream),
            follow_redirects=False,
        )
    return _singleton


async def aclose() -> None:
    global _singleton
    if _singleton is not None:
        await _singleton.aclose()
        _singleton = None


def auth_headers(api_key: str) -> dict[str, str]:
    return {
        "authorization": f"Bearer {api_key}",
        "content-type": "application/json",
        # Identify ourselves upstream. Providers rate-limit and debug by this,
        # and a proxy that hides is a proxy nobody can help.
        "user-agent": f"sentrara/{get_settings().version}",
    }


@dataclass(frozen=True)
class KeyCheck:
    """The result of asking a provider whether a key works.

    `ok` and `reachable` are separate answers because the caller acts on them
    differently. A key the provider actively rejected can never work, so storing
    it would replace a working connection with a dead one. A provider we simply
    could not contact says nothing about the key, and refusing to save it over a
    network blip would be wrong.
    """

    ok: bool
    reachable: bool
    detail: str

    @property
    def rejected(self) -> bool:
        """The provider answered, and the answer was no."""
        return self.reachable and not self.ok


async def verify_key(provider: Provider, api_key: str) -> KeyCheck:
    """Ask the provider whether a pasted key works, before it is stored.

    Without this the first sign that a key was mistyped is a failed call in the
    user's own application, hours later, in someone else's logs.
    """
    try:
        response = await client().get(
            f"{provider.base_url}/models", headers=auth_headers(api_key), timeout=15.0
        )
    except httpx.HTTPError:
        return KeyCheck(
            ok=False, reachable=False, detail="Could not reach the provider to check this key."
        )

    if response.status_code == 200:
        return KeyCheck(ok=True, reachable=True, detail="")
    if response.status_code in (401, 403):
        return KeyCheck(ok=False, reachable=True, detail=f"{provider.label} rejected this key.")
    # Any other status is the provider misbehaving rather than a verdict on the
    # key, so it is treated as unreachable rather than as a rejection.
    return KeyCheck(
        ok=False,
        reachable=False,
        detail=f"{provider.label} returned {response.status_code} when checking this key.",
    )
