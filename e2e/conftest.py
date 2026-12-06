"""Fixtures: the stack's settings, Chromium, pages that keep a trace and a
screenshot when a test fails, and the seeded Demo Lender members."""

from __future__ import annotations

import os
import re
import time
from collections.abc import Callable, Generator, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest
from playwright.sync_api import (
    Browser,
    BrowserContext,
    Page,
    Playwright,
    Route,
    expect,
    sync_playwright,
)

from e2e.api import Member, application, found, invite, need
from e2e.config import Settings

ARTIFACTS = Path(__file__).parent / "artifacts"
VIEWPORTS: dict[str, dict[str, Any]] = {
    "desktop": {"viewport": {"width": 1280, "height": 900}},
    "phone": {"viewport": {"width": 390, "height": 844}, "is_mobile": True, "has_touch": True},
}
DEMO_ORG = "Demo Lender"
DEMO_APP = "Customer Support Bot"

OpenPage = Callable[..., Page]
# Pages wait on the worker, the detectors and the review queue, not only on React.
expect.set_options(timeout=15_000)
_reports = pytest.StashKey[dict[str, pytest.TestReport]]()


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_runtest_makereport(
    item: pytest.Item, call: pytest.CallInfo[None]
) -> Generator[None, pytest.TestReport, pytest.TestReport]:
    report = yield
    item.stash.setdefault(_reports, {})[report.when] = report
    return report


def failed(node: pytest.Item) -> bool:
    return any(r.failed for r in node.stash.get(_reports, {}).values())


@pytest.fixture(scope="session")
def settings() -> Settings:
    return Settings.from_env()


@pytest.fixture(scope="session")
def playwright() -> Iterator[Playwright]:
    with sync_playwright() as driver:
        yield driver


@pytest.fixture(scope="session")
def browser(playwright: Playwright) -> Iterator[Browser]:
    browser = playwright.chromium.launch(headless=not os.environ.get("E2E_HEADED"))
    yield browser
    browser.close()


def local_build(settings: Settings, context: BrowserContext) -> None:
    """E2E_CONSOLE_DIST / E2E_LENDER_DIST: serve a frontend's pages from a local
    `npm run build` while its API calls still reach the stack, to check a
    frontend change before anyone rebuilds the images."""
    for variable, base, api in (
        ("E2E_CONSOLE_DIST", settings.base, ("/api/", "/v1/")),
        ("E2E_LENDER_DIST", settings.lender, ("/api/",)),
    ):
        folder = os.environ.get(variable)
        if folder:
            context.route(f"{base}/**", _serve(Path(folder), api))


def _serve(dist: Path, api: tuple[str, ...]) -> Callable[[Route], None]:
    def serve(route: Route) -> None:
        path = urlsplit(route.request.url).path
        if path.startswith(api):
            route.fallback()
            return
        file = dist / path.lstrip("/")
        route.fulfill(path=file if file.is_file() else dist / "index.html")

    return serve


@pytest.fixture
def open_page(
    browser: Browser, settings: Settings, request: pytest.FixtureRequest
) -> Iterator[OpenPage]:
    """A new browser (its own cookies) per call, traced; on failure the trace and
    a screenshot of every page go to e2e/artifacts/<test>/. An uncaught error in
    any page fails the test."""
    contexts: list[BrowserContext] = []
    errors: list[str] = []

    def open_(width: str = "desktop", **options: Any) -> Page:
        context = browser.new_context(**{**VIEWPORTS[width], **options})
        context.set_default_timeout(20_000)
        local_build(settings, context)
        context.tracing.start(screenshots=True, snapshots=True, sources=False)
        contexts.append(context)
        page = context.new_page()
        page.on("pageerror", lambda error: errors.append(f"{page.url}: {error}"))
        return page

    yield open_
    folder = ARTIFACTS / re.sub(r"[^\w.-]+", "_", request.node.nodeid)
    keep = failed(request.node)
    for index, context in enumerate(contexts):
        if keep:
            folder.mkdir(parents=True, exist_ok=True)
            for number, page in enumerate(context.pages):
                if not page.is_closed():
                    page.screenshot(
                        path=folder / f"browser{index}-page{number}.png", full_page=True
                    )
            context.tracing.stop(path=folder / f"browser{index}-trace.zip")
        else:
            context.tracing.stop()
        context.close()
    assert not errors, f"uncaught errors in the page: {errors}"


@dataclass
class DemoLender:
    """The seeded organisation Demo Lender, seen by its checking members."""

    app_id: str
    analyst: Member


def _demo_lender(settings: Settings) -> DemoLender:
    analyst = Member.existing(settings, "security_analyst", settings.login("CHECK_SECURITY"))
    analyst.sign_in()
    me = analyst.me()
    if me["organization"]["name"] != DEMO_ORG:
        raise RuntimeError(f"CHECK_SECURITY is not a member of {DEMO_ORG}")
    app_id = next((a["id"] for a in me["applications"] if a["name"] == DEMO_APP), None)
    if app_id is None:
        raise RuntimeError(f"{DEMO_ORG} has no {DEMO_APP}")
    provider = need(analyst.get(f"/api/v1/applications/{app_id}/provider")).json()
    connected = (provider.get("connection") or {}).get("provider")
    if connected != "demo":
        raise RuntimeError(
            f"{DEMO_ORG}'s {DEMO_APP} answers from {connected!r}, not the demo model: the "
            "Demo Lender's journeys would call a real provider"
        )
    return DemoLender(str(app_id), analyst)


@pytest.fixture(scope="session", autouse=True)
def demo_lender(settings: Settings) -> Iterator[DemoLender]:
    """Checked before anything runs: Demo Lender must answer from the demo
    model, so nothing this suite does reaches a real provider."""
    try:
        demo = _demo_lender(settings)
    except (RuntimeError, AssertionError, KeyError, httpx.HTTPError) as exc:
        pytest.exit(f"refusing to run: {exc}", returncode=3)
    yield demo
    demo.analyst.close()


@pytest.fixture(scope="session")
def privacy_officer(settings: Settings) -> Iterator[Member]:
    officer = Member.existing(settings, "privacy_officer", settings.login("CHECK_PRIVACY"))
    officer.sign_in()
    yield officer
    officer.close()


@dataclass
class AgedSession:
    """A Developer signed in when the run started, and the cookies of that session."""

    owner: Member
    member: Member
    app_id: str
    cookies: dict[str, str]
    signed_in: float


STEP_UP_TEST = "test_step_up_asks_refuses_a_wrong_code_and_completes"


@pytest.fixture(scope="session", autouse=True)
def aged_session(
    settings: Settings, request: pytest.FixtureRequest
) -> Iterator[AgedSession | None]:
    """Signed in at the start of the run, so that by the time the step-up test
    runs its sign-in no longer counts as a fresh code. Only when that test runs."""
    if not any(item.name == STEP_UP_TEST for item in request.session.items):
        yield None
        return
    org = found(settings, "Step-up")
    app_id = application(org, "Step-up bot")
    developer = invite(settings, org, "developer")
    developer.http.cookies.clear()
    developer.sign_in()
    cookies = {
        name: value
        for name, value in developer.http.cookies.items()
        if name.endswith(("sentrara_session", "sentrara_csrf"))
    }
    yield AgedSession(org.owner, developer, app_id, cookies, time.monotonic())
    org.close()
