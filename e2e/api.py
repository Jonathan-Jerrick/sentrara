"""The API side of the suite: people signed in over HTTP, the organisations the
journeys need, and the checks made after the browser has done its part."""

from __future__ import annotations

import secrets
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

import httpx
import pyotp

from e2e.config import Login, Settings

STEP_S = 30
CSRF_COOKIES = ("__Host-sentrara_csrf", "sentrara_csrf")


def poll[T](
    probe: Callable[[], T | None],
    *,
    what: str,
    timeout_s: float = 60,
    every_s: float = 0.5,
) -> T:
    """`probe()` until it returns something other than None or False, or fail
    saying what never happened. The only waiting the suite does."""
    deadline = time.monotonic() + timeout_s
    while True:
        found = probe()
        if found is not None and found is not False:
            return found
        if time.monotonic() > deadline:
            raise TimeoutError(f"waited {timeout_s:.0f} s for {what}")
        time.sleep(every_s)


def step_now() -> int:
    return int(time.time() // STEP_S)


class Totp:
    """Codes for one account. The server accepts a code for its own 30-second
    step or one either side, never a step at or before the last it accepted, so
    the suite uses this step and the next, then waits for the clock."""

    def __init__(self, secret: str) -> None:
        self._secret = secret
        self.last = -1

    def code(self) -> str:
        poll(
            lambda: max(step_now(), self.last + 1) <= step_now() + 1,
            what="the next two-factor step",
            timeout_s=STEP_S * 2 + 5,
            every_s=0.25,
        )
        self.last = max(step_now(), self.last + 1)
        return pyotp.TOTP(self._secret).at(self.last * STEP_S)

    def wrong(self) -> str:
        """Six digits that are no code of any nearby step."""
        near = {pyotp.TOTP(self._secret).at((step_now() + d) * STEP_S) for d in (-1, 0, 1, 2)}
        return next(c for c in ("000000", "111111", "222222", "333333", "444444") if c not in near)


def error_code(response: httpx.Response) -> str:
    if response.status_code < 400:
        return ""
    try:
        body = response.json()
    except ValueError:
        return ""
    return str(body.get("error", {}).get("code", "")) if isinstance(body, dict) else ""


def need(response: httpx.Response, *codes: int) -> httpx.Response:
    wanted = codes or tuple(range(200, 300))
    if response.status_code not in wanted:
        raise AssertionError(
            f"{response.request.method} {response.request.url.path}: "
            f"HTTP {response.status_code} {response.text[:300]}"
        )
    return response


def next_minute() -> None:
    """The sign-in routes allow ten attempts a minute per address, counted in
    fixed windows shared with everyone else checking this stack."""
    window = int(time.time() // 60)
    poll(lambda: int(time.time() // 60) > window, what="the next minute", timeout_s=65)


def wait_out_throttle(response: httpx.Response) -> bool:
    if response.status_code != 429:
        return False
    next_minute()
    return True


class Member:
    """One person's browser-less session: cookies, the CSRF header on writes,
    and a fresh code whenever the server asks for one."""

    def __init__(self, settings: Settings, role: str, username: str, password: str = "") -> None:
        self.settings = settings
        self.role = role
        self.username = username
        self.password = password or secrets.token_urlsafe(18)
        self.totp: Totp | None = None
        self.id = ""
        self.http = httpx.Client(base_url=settings.base, timeout=60)

    @classmethod
    def existing(cls, settings: Settings, role: str, login: Login) -> Member:
        member = cls(settings, role, login.username, login.password)
        member.totp = Totp(login.secret)
        return member

    def adopt(self, cookies: Iterable[Mapping[str, object]]) -> Member:
        """Use the session a browser signed in to, so the API sees exactly what
        the page did, without signing in (and spending a code) again."""
        for cookie in cookies:
            name, value = str(cookie["name"]), str(cookie["value"])
            if name.endswith(("sentrara_session", "sentrara_csrf")):
                self.http.cookies.set(name, value)
        return self

    def csrf(self) -> str:
        return next((self.http.cookies[n] for n in CSRF_COOKIES if n in self.http.cookies), "")

    def call(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        if method != "GET" and not self.csrf():
            self.http.get("/api/v1/auth/me")
        headers = dict(kwargs.pop("headers", None) or {})
        if method != "GET":
            headers["x-csrf-token"] = self.csrf()
        stepped = renewed = False
        while True:
            response = self.http.request(method, path, headers=headers, **kwargs)
            if path.startswith("/api/v1/auth/") and wait_out_throttle(response):
                continue
            if error_code(response) == "STEP_UP_REQUIRED" and self.totp and not stepped:
                stepped = True
                self.step_up()
                continue
            # A privileged session ends after 30 idle minutes, a long run's
            # seeded members included: sign in again, once.
            if (
                response.status_code == 401
                and self.id
                and self.totp
                and not renewed
                and not path.startswith("/api/v1/auth/")
            ):
                renewed = True
                self.sign_in()
                if method != "GET":
                    headers["x-csrf-token"] = self.csrf()
                continue
            return response

    def get(self, path: str, **kwargs: Any) -> httpx.Response:
        return self.call("GET", path, **kwargs)

    def post(self, path: str, **kwargs: Any) -> httpx.Response:
        return self.call("POST", path, **kwargs)

    def step_up(self) -> None:
        assert self.totp is not None
        for _ in range(3):
            if (
                self.post("/api/v1/auth/step-up", json={"code": self.totp.code()}).status_code
                == 204
            ):
                return
        raise AssertionError(f"{self.username}: no code was accepted for a step-up")

    def sign_in(self) -> None:
        """With a code; a code another checker used first is refused, so the next is tried."""
        assert self.totp is not None
        for _ in range(3):
            body = {"username": self.username, "password": self.password}
            response = self.post("/api/v1/auth/login", json={**body, "code": self.totp.code()})
            if response.status_code == 200:
                self.id = str(response.json()["member"]["id"])
                return
        need(response)

    def enrol(self) -> None:
        secret = need(self.post("/api/v1/auth/totp/setup")).json()["secret"]
        self.totp = Totp(str(secret))
        need(self.post("/api/v1/auth/totp/verify", json={"code": self.totp.code()}))

    def me(self) -> dict[str, Any]:
        body: dict[str, Any] = need(self.get("/api/v1/auth/me")).json()
        return body

    def close(self) -> None:
        self.http.close()


@dataclass
class Org:
    """One of the suite's own organisations, `qa-<stamp> <label>`."""

    name: str
    owner: Member
    people: dict[str, Member] = field(default_factory=dict)
    app_id: str = ""

    def close(self) -> None:
        for person in {id(p): p for p in (self.owner, *self.people.values())}.values():
            person.close()


def username(settings: Settings, label: str) -> str:
    return f"qa-{settings.stamp}-{label}-{secrets.token_hex(2)}".lower()


def found(settings: Settings, label: str) -> Org:
    """Signed up and enrolled over the API: for journeys about something else."""
    owner = Member(settings, "owner", username(settings, label.split(maxsplit=1)[0]))
    name = f"qa-{settings.stamp} {label}"
    need(
        owner.post(
            "/api/v1/auth/signup",
            json={
                "organization_name": name,
                "username": owner.username,
                "password": owner.password,
            },
        )
    )
    owner.enrol()
    owner.id = str(owner.me()["member"]["id"])
    return Org(name, owner)


def create_invite(org: Org, role: str) -> str:
    return str(need(org.owner.post("/api/v1/invites", json={"role": role})).json()["token"])


def invite(settings: Settings, org: Org, role: str) -> Member:
    token = create_invite(org, role)
    person = Member(settings, role, username(settings, role.split("_", maxsplit=1)[0]))
    accepted = need(
        person.post(
            "/api/v1/auth/invites/accept",
            json={"token": token, "username": person.username, "password": person.password},
        )
    )
    person.id = str(accepted.json()["member"]["id"])
    person.enrol()
    org.people[role] = person
    return person


def application(org: Org, name: str, **settings: Any) -> str:
    owner = org.owner
    app_id = str(need(owner.post("/api/v1/applications", json={"name": name})).json()["id"])
    path = f"/api/v1/applications/{app_id}"
    need(owner.call("PUT", f"{path}/provider", json={"provider": "demo"}))
    if settings:
        need(owner.call("PATCH", path, json=settings))
    return app_id


def mint_key(org: Org, app_id: str, mode: str) -> str:
    minted = org.owner.post(
        f"/api/v1/applications/{app_id}/keys", json={"name": f"qa {mode}", "mode": mode}
    )
    return str(need(minted, 201).json()["api_key"])


def chat(
    settings: Settings,
    key: str,
    text: str,
    customer: str,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    """One call through the gateway itself, as a company's backend makes it."""
    with httpx.Client(base_url=settings.gateway, timeout=60) as gateway:
        return gateway.post(
            "/v1/chat/completions",
            headers={
                "authorization": f"Bearer {key}",
                "x-sentrara-user": customer,
                **(headers or {}),
            },
            json={"model": "demo", "messages": [{"role": "user", "content": text}]},
        )


def written_call(member: Member, app_id: str, call_id: str) -> dict[str, Any]:
    """The call as the worker recorded it; the gateway answers before that."""

    def read() -> dict[str, Any] | None:
        found = member.get(f"/api/v1/applications/{app_id}/calls/{call_id}")
        return found.json() if found.status_code == 200 else None

    return poll(read, what=f"call {call_id} to be written")


def customer_id(member: Member, app_id: str, external: str) -> str:
    def read() -> str | None:
        found = member.get(f"/api/v1/applications/{app_id}/customers", params={"q": external})
        items = found.json().get("items", []) if found.status_code == 200 else []
        return next((str(c["id"]) for c in items if c.get("external_id") == external), None)

    return poll(read, what=f"customer {external}")
