"""The application factory.

Two surfaces are mounted here and kept separable. The gateway (`/v1/*`) is
latency-critical and authenticated by an application's API key. The console API
(`/api/v1/*`) is query-shaped and authenticated by a session cookie, with a
double-submit CSRF token on every state-changing request. They share
nothing except `core`, so splitting them later means changing an entrypoint
rather than rewriting anything.

There is no CORS middleware, because the console and the API are served from one
origin. A browser never makes a cross-origin request here, so anything CORS
would permit is a route someone else's page could take.
"""

from __future__ import annotations

import asyncio
import contextlib
import gc
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from fastapi.routing import APIRoute
from sqlalchemy import text
from sqlalchemy.exc import DataError, DBAPIError
from sqlalchemy.exc import TimeoutError as PoolTimeout
from sqlalchemy.orm.exc import StaleDataError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.routing import Match

from app import openapi
from app.core import csrf
from app.core.config import get_settings
from app.core.errors import AppError, CsrfFailed, DatabaseUnavailable, ErrorCode
from app.core.logging import account_var, configure, get_logger, request_id_var
from app.db import redis as redis_module
from app.db import session as session_module
from app.db.redis import Purpose
from app.ml import runtime as ml_runtime
from app.modules.alerts.router import incidents_router
from app.modules.alerts.router import router as alerts_router
from app.modules.audit.router import router as audit_router
from app.modules.customers.router import router as customers_router
from app.modules.detect import pipeline as detect
from app.modules.exports.router import router as exports_router
from app.modules.gateway import relay
from app.modules.gateway.chat import router as chat_router
from app.modules.gateway.usage import router as usage_router
from app.modules.governance.router import router as policy_router
from app.modules.governance.sandbox import router as sandbox_router
from app.modules.grounding import check as grounding
from app.modules.identity.applications import router as applications_router
from app.modules.identity.auth import router as auth_router
from app.modules.identity.members import router as members_router
from app.modules.ledger.router import calls_router, ledger_router
from app.modules.metrics.activity import router as activity_router
from app.modules.metrics.dashboard import router as dashboard_router
from app.modules.metrics.detectors import router as detectors_router
from app.modules.metrics.router import router as metrics_router
from app.modules.metrics.usage_page import router as usage_page_router
from app.modules.privacy import keys as privacy_keys
from app.modules.privacy import sampler
from app.modules.privacy.api import router as data_requests_router
from app.modules.privacy.router import customer_router as privacy_customer_router
from app.modules.privacy.router import router as privacy_router
from app.modules.reports.router import router as reports_router
from app.modules.review.router import dispute_router, review_router, support_router
from app.modules.savings.router import router as savings_router
from app.modules.setup.router import router as setup_router
from app.modules.setup.router import test_call_router
from app.modules.status import restarts, watchdog
from app.modules.status.router import public_router as public_status_router
from app.modules.status.router import router as status_router
from app.modules.webhooks.router import router as webhooks_router
from app.providers import client as provider_client

logger = get_logger(__name__)

# The same headers Caddy sets, so a response is protected whether or not it went
# through the proxy.
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; "
        "base-uri 'self'; form-action 'self'"
    ),
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
}
# Only meaningful over https; a browser ignores it on plain http anyway.
HSTS = "max-age=31536000"


def protect[R: Response](request: Request, response: R) -> R:
    for name, value in SECURITY_HEADERS.items():
        response.headers[name] = value
    if request.url.scheme == "https":
        response.headers["Strict-Transport-Security"] = HSTS
    return response


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    configure(settings.log_level)

    for warning in settings.warnings():
        logger.warning("configuration warning", extra={"detail": warning})

    # Warmed here rather than lazily. The first `run` on a session builds
    # kernels, so a model that is merely loaded still costs a second on its
    # first real use — and that would be a user request, not a deploy.
    warmed = ml_runtime.warm()
    for model, ok in warmed.items():
        if not ok:
            logger.warning("detector model unavailable", extra={"model": model})

    # Then through the real pipeline, both sides, short and long text, twice:
    # the thread pool and each model's larger shapes are built here rather than
    # on the first customer's call, which otherwise went out partially checked.
    await detect.warm_up()
    await privacy_keys.assert_startable()
    # Everything built so far (models, tokenizers, modules) lives as long as the
    # process. Left in the collector's view, every full collection walked it:
    # 40-75 ms (once 195 ms) every ten seconds under load, freezing every thread,
    # which is what made record hand-offs miss their 50 ms together.
    gc.collect()
    gc.freeze()

    # Kept warm while idle: a quiet minute left the next call partly checked.
    warmer = asyncio.create_task(detect.keep_warm(), name="keep-warm")
    # Watches the worker, which cannot report its own absence, and the gateway
    # processes that died without shutting down.
    with contextlib.suppress(Exception):
        await restarts.beat()
    watch = asyncio.create_task(watchdog.run(), name="worker-watch")

    logger.info(
        "started",
        extra={
            "env": settings.env,
            "version": settings.version,
            "models": sorted(k for k, ok in warmed.items() if ok),
        },
    )
    try:
        yield
    finally:
        for task in (warmer, watch):
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        # A relay can outlive the request that created it, so shutting down
        # without waiting for one would lose exactly the records it was
        # finishing. Bounded: a hung upstream must not hold the process open.
        # A clean stop is not a restart.
        with contextlib.suppress(Exception):
            await restarts.leave()
        await relay.drain()
        await grounding.drain()
        await sampler.drain()
        await provider_client.aclose()
        await redis_module.dispose()
        await session_module.dispose()


def create_app() -> FastAPI:
    settings = get_settings()

    app = FastAPI(
        title="Sentrara",
        version=settings.version,
        summary="A protection and governance layer between an AI product and its model provider.",
        description=(
            "Point an OpenAI-compatible client at this base URL with an application key. "
            "Every request and answer is checked, acted on, priced and recorded as "
            "metadata in a tamper-evident ledger; no message text is stored."
        ),
        lifespan=lifespan,
        docs_url="/docs" if settings.enable_docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.enable_docs else None,
    )

    @app.middleware("http")
    async def csrf_guard(request: Request, call_next: Any) -> Any:
        if csrf.protected(request) and not csrf.valid(request):
            error = CsrfFailed()
            request_id = getattr(request.state, "request_id", None) or request_id_var.get()
            return JSONResponse(status_code=error.status_code, content=error.envelope(request_id))
        response = await call_next(request)
        # Hand every console visitor a token before their first write, so even
        # sign-in is protected against a forged cross-site submission.
        if (
            request.url.path.startswith("/api/")
            and csrf.cookie_name() not in request.cookies
            and not csrf.already_issued(response)
        ):
            csrf.issue(response, secure=settings.secure_cookies)
        return response

    # Registered after `csrf_guard`, so it wraps it: a refused request is still
    # logged with its request id.
    @app.middleware("http")
    async def observability(request: Request, call_next: Any) -> Any:
        request_id = request.headers.get("x-request-id") or uuid.uuid4().hex
        # Also on the request itself. The handler for an unhandled exception
        # runs in Starlette's outermost middleware, outside this one, where the
        # context variable has already been reset. The id has to travel
        # somewhere the handler can still reach it.
        request.state.request_id = request_id
        token = request_id_var.set(request_id)
        account_token = account_var.set("-")
        started = time.perf_counter()
        try:
            response = await call_next(request)

            elapsed = (time.perf_counter() - started) * 1000
            response.headers["x-request-id"] = request_id
            if not request.url.path.startswith(("/health", "/ready")):
                # A dependency runs in its own context here, so the tenant it
                # resolved never reaches this contextvar. It travels on the
                # request instead, or every access log line says "-" and the
                # one question these lines exist to answer, which tenant this
                # was, cannot be answered from them.
                account_var.set(getattr(request.state, "account", None) or "-")
                # Logged before the reset below, or every access log line
                # carries a request id of "-" and correlates with nothing.
                logger.info(
                    "request",
                    extra={
                        "method": request.method,
                        "path": request.url.path,
                        "status": response.status_code,
                        "duration_ms": round(elapsed, 2),
                    },
                )
            return response
        finally:
            request_id_var.reset(token)
            account_var.reset(account_token)

    # Registered last, so it wraps everything above: a refusal gets the headers too.
    @app.middleware("http")
    async def security_headers(request: Request, call_next: Any) -> Any:
        return protect(request, await call_next(request))

    _handlers(app)
    app.include_router(chat_router)
    app.include_router(usage_router)
    app.include_router(auth_router)
    app.include_router(members_router)
    app.include_router(applications_router)
    app.include_router(customers_router)
    app.include_router(calls_router)
    app.include_router(ledger_router)
    app.include_router(metrics_router)
    app.include_router(policy_router)
    app.include_router(sandbox_router)
    app.include_router(review_router)
    app.include_router(dispute_router)
    app.include_router(support_router)
    app.include_router(audit_router)
    app.include_router(savings_router)
    app.include_router(data_requests_router)
    app.include_router(privacy_router)
    app.include_router(privacy_customer_router)
    app.include_router(webhooks_router)
    app.include_router(alerts_router)
    app.include_router(incidents_router)
    app.include_router(exports_router)
    app.include_router(reports_router)
    app.include_router(dashboard_router)
    app.include_router(activity_router)
    app.include_router(usage_page_router)
    app.include_router(detectors_router)
    app.include_router(status_router)
    app.include_router(public_status_router)
    app.include_router(setup_router)
    app.include_router(test_call_router)

    @app.get("/health", include_in_schema=False)
    async def health() -> dict[str, str]:
        """Liveness only. Deliberately touches nothing.

        A liveness probe that fails when Postgres is slow takes a healthy
        instance out of rotation in the middle of an incident.
        """
        return {"status": "ok", "version": settings.version}

    @app.get("/ready", include_in_schema=False)
    async def ready() -> JSONResponse:
        checks: dict[str, Any] = {}
        try:
            async with session_module.session_scope() as db:
                await db.execute(text("SELECT 1"))
            checks["database"] = {"ok": True}
        except Exception as exc:  # noqa: BLE001 - readiness reports any failure, by its type
            checks["database"] = {"ok": False, "detail": type(exc).__name__}

        checks["redis_stream"] = {"ok": await redis_module.healthy(Purpose.STREAM)}

        database_ok = checks["database"]["ok"]
        # Not ready without the stream either: the gateway refuses every call
        # it cannot record, so an instance without it can serve nothing.
        stream_ok = checks["redis_stream"]["ok"]
        status = "ok" if database_ok and stream_ok else "down"

        return JSONResponse(
            status_code=200 if database_ok and stream_ok else 503,
            content={
                "status": status,
                "checks": checks,
                "warnings": settings.warnings(),
                "environment": settings.env,
            },
        )

    openapi.install(app)
    return app


def _data_exception(exc: DBAPIError) -> bool:
    """SQLSTATE class 22, "data exception". asyncpg's errors reach SQLAlchemy as
    DataError only for some codes, so the code itself decides."""
    if isinstance(exc, DataError):
        return True
    cause = exc.orig.__cause__ if exc.orig is not None else None
    sqlstate = getattr(exc.orig, "pgcode", None) or getattr(cause, "sqlstate", None) or ""
    return str(sqlstate).startswith("22")


def allowed_methods(app: FastAPI, request: Request) -> list[str]:
    methods: set[str] = set()
    for route in app.router.routes:
        if isinstance(route, APIRoute) and route.matches(request.scope)[0] != Match.NONE:
            methods |= route.methods
    return sorted(methods)


def _handlers(app: FastAPI) -> None:
    def request_id_of(request: Request) -> str:
        return getattr(request.state, "request_id", None) or request_id_var.get()

    def render(request: Request, exc: AppError, request_id: str) -> JSONResponse:
        """OpenAI's envelope on `/v1`, ours everywhere else."""
        openai_surface = request.url.path.startswith("/v1/")
        body = exc.openai_envelope(request_id) if openai_surface else exc.envelope(request_id)
        return JSONResponse(
            status_code=exc.status_code,
            content=body,
            headers={**exc.headers(), "x-request-id": request_id},
        )

    @app.exception_handler(AppError)
    async def app_error(request: Request, exc: AppError) -> JSONResponse:
        return render(request, exc, request_id_of(request))

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        first = exc.errors()[0] if exc.errors() else {}
        param = ".".join(str(p) for p in first.get("loc", []) if p != "body")
        error = AppError(first.get("msg", "validation failed"), param=param or None)
        error.status_code = 422
        error.code = ErrorCode.VALIDATION_FAILED
        return render(request, error, request_id_of(request))

    @app.exception_handler(StaleDataError)
    async def stale(request: Request, _exc: StaleDataError) -> JSONResponse:
        """The row was deleted or changed by another request between this one's
        read and its write, as four concurrent requests can."""
        error = AppError("It was changed or removed while you were saving. Reload and try again.")
        error.status_code = 409
        error.code = ErrorCode.CONFLICT
        return render(request, error, request_id_of(request))

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        """The framework's own refusals (a body that is not JSON, no such path or
        method) in the same envelope as every other error."""
        codes = {
            404: ErrorCode.NOT_FOUND,
            405: ErrorCode.METHOD_NOT_ALLOWED,
            413: ErrorCode.PAYLOAD_TOO_LARGE,
        }
        messages = {404: "Not found.", 405: "Method not allowed."}
        error = AppError(messages.get(exc.status_code) or str(exc.detail))
        error.status_code = exc.status_code
        error.code = codes.get(exc.status_code, ErrorCode.INVALID_REQUEST)
        response = render(request, error, request_id_of(request))
        if exc.status_code == 405:
            # Starlette names only the first matching route's methods; a path
            # served by several routes supports all of theirs.
            response.headers["Allow"] = ", ".join(allowed_methods(app, request))
        return response

    @app.exception_handler(Exception)
    async def unhandled(request: Request, _exc: Exception) -> JSONResponse:
        """Opaque by design.

        A driver message or stack trace returned to a caller leaks both the
        customer's data and this service's topology. The request id is the
        bridge between what the caller sees and what the logs hold.
        """
        request_id = request_id_of(request) or uuid.uuid4().hex
        logger.exception("unhandled exception", extra={"path": request.url.path})
        # Answered outside every middleware, so the headers are added here.
        error = AppError("An internal error occurred.")
        return protect(request, render(request, error, request_id))

    @app.exception_handler(PoolTimeout)
    async def unavailable(request: Request, exc: Exception) -> JSONResponse:
        """No database connection to be had: refused like the database being down."""
        logger.warning("database unavailable", extra={"error": type(exc).__name__})
        return render(request, DatabaseUnavailable(), request_id_of(request))

    @app.exception_handler(DBAPIError)
    async def data_error(request: Request, exc: DBAPIError) -> JSONResponse:
        """A value the database refused (out of range, too long, a NUL byte) that
        validation let through. Answered as the caller's mistake, but logged
        loudly with the route, because the schema should have caught it. Never
        the value itself. A connection lost mid-statement is the database being
        unavailable; any other database error is a 500."""
        if exc.connection_invalidated:
            return await unavailable(request, exc)
        if not _data_exception(exc):
            return await unhandled(request, exc)
        route = getattr(request.scope.get("route"), "path", request.url.path)
        logger.error(
            "database refused a request value",
            extra={"route": route, "method": request.method, "error": type(exc.orig).__name__},
        )
        error = AppError("A value in the request is out of range or not valid.")
        error.status_code = 422
        error.code = ErrorCode.VALIDATION_FAILED
        return render(request, error, request_id_of(request))


app = create_app()
