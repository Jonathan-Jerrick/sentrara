"""The application factory's own paths: HSTS over https only, a 405 naming every
method a path serves, readiness when the database is down, and a lifespan that
starts its background work and stops all of it."""

from __future__ import annotations

import asyncio
import contextlib
import gc
import logging
import uuid
from collections.abc import AsyncIterator, Iterator

import httpx
import pytest

from app.core.config import get_settings
from app.db import redis as redis_module
from app.db import session as session_module
from app.db.redis import Purpose
from app.main import HSTS, create_app
from app.ml import runtime as ml_runtime
from app.modules.detect import pipeline as detect
from tests.production import KEY


def _client(scheme: str = "http") -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app()), base_url=f"{scheme}://sentrara"
    )


@pytest.mark.parametrize(("scheme", "hsts"), [("https", True), ("http", False)])
async def test_hsts_is_sent_over_https_only(scheme: str, hsts: bool) -> None:
    async with _client(scheme) as http:
        response = await http.get("/health")
    assert response.status_code == 200
    assert (response.headers.get("strict-transport-security") == HSTS) is hsts
    # The rest of the protective headers go out either way.
    assert response.headers["x-frame-options"] == "DENY"


async def test_a_wrong_method_names_every_method_the_path_serves() -> None:
    """Changing and removing a member are two routes on one path; Starlette
    alone would name only the first one's method."""
    async with _client() as http:
        response = await http.get(f"/api/v1/members/{uuid.uuid4()}")
    assert response.status_code == 405
    assert response.json()["error"]["code"] == "METHOD_NOT_ALLOWED"
    assert response.headers["allow"] == "DELETE, PATCH"


async def test_an_unknown_path_is_a_404_in_the_same_envelope() -> None:
    async with _client() as http:
        response = await http.get("/api/v1/no-such-thing")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "NOT_FOUND"
    assert response.json()["error"]["request_id"] == response.headers["x-request-id"]


async def test_readiness_reports_a_database_failure_by_type_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    @contextlib.asynccontextmanager
    async def unreachable() -> AsyncIterator[None]:
        raise ConnectionRefusedError("connect to 10.0.0.9:5432 refused, password=hunter2")
        yield  # pragma: no cover - makes this a generator

    async def stream_up(purpose: Purpose) -> bool:
        return True

    monkeypatch.setattr(session_module, "session_scope", unreachable)
    monkeypatch.setattr(redis_module, "healthy", stream_up)
    async with _client() as http:
        response = await http.get("/ready")
    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "down"
    assert body["checks"]["database"] == {"ok": False, "detail": "ConnectionRefusedError"}
    # The driver's message, with its address and anything else in it, stays inside.
    assert "10.0.0.9" not in response.text
    assert "hunter2" not in response.text


# --------------------------------------------------------------------------
# lifespan
# --------------------------------------------------------------------------


class _Collect(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


@pytest.fixture
def startup_log() -> Iterator[_Collect]:
    """On the module's own logger, because startup replaces the root handlers;
    the root's are put back afterwards for the rest of the suite."""
    root = logging.getLogger()
    access = logging.getLogger("uvicorn.access")
    saved = (list(root.handlers), root.level, access.disabled)
    collect = _Collect()
    logger = logging.getLogger("app.main")
    logger.addHandler(collect)
    yield collect
    logger.removeHandler(collect)
    root.handlers, root.level, access.disabled = saved[0], saved[1], saved[2]
    # Startup freezes everything alive into the permanent generation.
    gc.unfreeze()


def _running(*names: str) -> set[str]:
    return {t.get_name() for t in asyncio.all_tasks() if not t.done()} & set(names)


async def test_startup_warms_reports_and_shutdown_stops_its_background_work(
    monkeypatch: pytest.MonkeyPatch, startup_log: _Collect
) -> None:
    """Model loading is replaced by its result: what is under test is what the
    process does with a missing model, not ONNX Runtime."""
    settings = get_settings()
    monkeypatch.setattr(settings, "env", "production")
    monkeypatch.setattr(settings, "enable_docs", True)
    # With training's own key set, the production start check needs no database.
    monkeypatch.setattr(settings, "training_key", KEY)
    monkeypatch.setattr(ml_runtime, "warm", lambda: {"injection": True, "toxicity": False})
    warmed: list[bool] = []

    async def warm_up(rounds: int = 2) -> None:
        warmed.append(True)

    monkeypatch.setattr(detect, "warm_up", warm_up)

    app = create_app()
    async with app.router.lifespan_context(app):
        assert _running("keep-warm", "worker-watch") == {"keep-warm", "worker-watch"}
    assert _running("keep-warm", "worker-watch") == set()

    assert warmed == [True]
    by_message = {r.getMessage(): r for r in startup_log.records}
    assert by_message["configuration warning"].__dict__["detail"] == (
        "The interactive API explorer is enabled in production."
    )
    assert by_message["detector model unavailable"].__dict__["model"] == "toxicity"
    assert by_message["started"].__dict__["models"] == ["injection"]
