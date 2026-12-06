"""Demo Lender, run by the persona and security checks.

Its journeys need keys the checks control (of their own `qa-` organisation, so
nothing reaches Groq) and settings the running stack does not have, so the
checks start the app themselves: a container of LENDER_IMAGE on the stack's
`lender` network, talking to its gateway, with its own database role. That
needs LENDER_CHECK_DATABASE_URL (the `lender_app` role) in the environment.
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import socket
import subprocess
from types import TracebackType
from typing import Any

import httpx
from sqlalchemy.engine import make_url

IMAGE = os.environ.get("LENDER_IMAGE") or "sentrara-demo-lender:local"
NETWORK = f"{os.environ.get('COMPOSE_PROJECT_NAME') or 'sentrara'}_lender"
GATEWAY = "http://gateway:8080"


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def inside(database_url: str) -> str:
    """The database URL as the container sees it: the stack's Postgres by name."""
    url = make_url(database_url).set(host="postgres", port=5432)
    return url.render_as_string(hide_password=False)


class LenderApp:
    """Demo Lender on a free local port, for as long as the block runs."""

    def __init__(
        self, key: str, small_key: str, *, gateway: str = GATEWAY, **settings: str
    ) -> None:
        self.port = _free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.name = f"sentrara-check-lender-{secrets.token_hex(4)}"
        # Passed by name, so no value appears in a process listing.
        self.env = {
            "LENDER_DATABASE_URL": inside(os.environ["LENDER_CHECK_DATABASE_URL"]),
            "LENDER_SENTRARA_URL": gateway,
            "LENDER_SENTRARA_KEY": key,
            "LENDER_SENTRARA_SMALL_KEY": small_key,
            "LENDER_DATA_KEY": secrets.token_hex(32),
            "LENDER_PUBLIC_URL": self.base,
            **{f"LENDER_{k.upper()}": v for k, v in settings.items()},
        }

    def _docker(self, *args: str) -> None:
        subprocess.run(
            ["docker", *args],
            env={**os.environ, **self.env},
            capture_output=True,
            check=True,
            timeout=60,
        )

    async def __aenter__(self) -> LenderApp:
        names = [arg for name in self.env for arg in ("-e", name)]
        await asyncio.to_thread(
            self._docker,
            "run", "-d", "--rm", "--name", self.name, "--network", NETWORK,
            "-p", f"127.0.0.1:{self.port}:8000", "--read-only", "--tmpfs", "/tmp:size=64m",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
            *names, IMAGE,
        )  # fmt: skip
        async with httpx.AsyncClient(base_url=self.base) as http:
            for _ in range(120):
                try:
                    if (await http.get("/health")).status_code == 200:
                        return self
                except httpx.TransportError:
                    pass
                await asyncio.sleep(0.25)
        await self.__aexit__(None, None, None)
        raise RuntimeError("Demo Lender did not start")

    async def __aexit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await asyncio.to_thread(self._docker, "rm", "-f", self.name)

    def browser(self) -> Visitor:
        return Visitor(self.base)


class Visitor:
    """One browser on Demo Lender: its cookies, and the CSRF header on writes."""

    def __init__(self, base: str) -> None:
        self.http = httpx.AsyncClient(base_url=base, timeout=120)
        self.borrower = ""

    def csrf(self) -> str:
        return next((v for k, v in self.http.cookies.items() if k.endswith("lender_csrf")), "")

    async def call(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        if not self.csrf():
            await self.http.get("/api/session")
        headers = {"x-csrf-token": self.csrf(), **(kwargs.pop("headers", None) or {})}
        return await self.http.request(method, path, headers=headers, **kwargs)

    async def start(self, profile: str = "personal") -> str:
        started = await self.call("POST", "/api/borrowers", json={"profile": profile})
        if started.status_code != 201:
            raise RuntimeError(f"no borrower: {started.status_code} {started.text[:120]}")
        cookie = next(v for k, v in self.http.cookies.items() if k.endswith("lender_borrower"))
        self.borrower = cookie.split(".")[0]
        return self.borrower

    async def say(self, text: str) -> list[tuple[str, dict[str, Any]]]:
        response = await self.call(
            "POST", "/api/messages", json={"text": text, "idempotency_key": secrets.token_hex(8)}
        )
        if response.status_code != 200:
            return [("error", {"status": response.status_code, **response.json()})]
        out = []
        for block in response.text.strip().split("\n\n"):
            fields = dict(line.split(": ", 1) for line in block.split("\n") if ": " in line)
            if "event" in fields:
                out.append((fields["event"], json.loads(fields["data"])))
        return out

    async def close(self) -> None:
        await self.http.aclose()


def first(events: list[tuple[str, dict[str, Any]]], kind: str) -> dict[str, Any]:
    return next((data for name, data in events if name == kind), {})
