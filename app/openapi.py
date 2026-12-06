"""The OpenAPI document, saying what the service really does: which surface
needs which credential, every error status it can answer, and the error
envelope it answers with (FastAPI's default 422 body is never what comes back).
A fuzzer reading it can then check conformance instead of guessing."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI
from fastapi.dependencies.models import Dependant
from fastapi.openapi.utils import get_openapi
from fastapi.routing import APIRoute

from app.core import csrf
from app.core.config import get_settings
from app.modules.identity.deps import get_actor, session_cookie

# Every status an AppError on that surface can carry. 5xx on the console API is
# the sandbox with no free detector thread; on /v1 also the provider's own.
_API_ERRORS = ("400", "401", "403", "404", "409", "410", "413", "422", "429", "503")
_GATEWAY_ERRORS = (
    "400", "401", "402", "403", "404", "409", "410", "413", "422", "429", "502", "503", "504",
)  # fmt: skip

_SENTRARA_ERROR = {
    "type": "object",
    "required": ["error"],
    "properties": {
        "error": {
            "type": "object",
            "required": ["code", "message"],
            "properties": {
                "code": {"type": "string"},
                "message": {"type": "string"},
                "request_id": {"type": "string"},
                "param": {"type": "string"},
                "meta": {"type": "object"},
            },
        }
    },
}
_OPENAI_ERROR = {
    "type": "object",
    "required": ["error"],
    "properties": {
        "error": {
            "type": "object",
            "required": ["message", "type", "code"],
            "properties": {
                "message": {"type": "string"},
                "type": {"type": "string"},
                "param": {"type": ["string", "null"]},
                "code": {"type": "string"},
                "request_id": {"type": "string"},
            },
        }
    },
}


def _needs_session(dependant: Dependant) -> bool:
    return any(sub.call is get_actor or _needs_session(sub) for sub in dependant.dependencies)


def _error_response(name: str) -> dict[str, Any]:
    return {
        "description": "An error, in the surface's envelope",
        "content": {"application/json": {"schema": {"$ref": f"#/components/schemas/{name}"}}},
    }


def _cap(schemas: dict[str, Any], field: str, maximum: int) -> None:
    """A limit set in the environment, not the model: stated as the running
    service's own, so a value the schema allows is one the service accepts."""
    for schema in schemas.values():
        prop = schema.get("properties", {}).get(field)
        if prop is None:
            continue
        for part in [prop, *prop.get("anyOf", [])]:
            if part.get("type") == "integer":
                part["maximum"] = min(part.get("maximum", maximum), maximum)


def describe(app: FastAPI) -> dict[str, Any]:
    spec = get_openapi(
        title=app.title,
        version=app.version,
        summary=app.summary,
        description=app.description,
        routes=app.routes,
    )
    components = spec.setdefault("components", {})
    components.setdefault("schemas", {}).update(
        {"SentraraError": _SENTRARA_ERROR, "OpenAIError": _OPENAI_ERROR}
    )
    components["securitySchemes"] = {
        "session": {"type": "apiKey", "in": "cookie", "name": session_cookie()},
        "csrf": {"type": "apiKey", "in": "header", "name": csrf.HEADER},
        "applicationKey": {"type": "http", "scheme": "bearer"},
    }
    sessions = {
        (method, route.path_format): _needs_session(route.dependant)
        for route in app.routes
        if isinstance(route, APIRoute)
        for method in route.methods
    }
    for path, operations in spec["paths"].items():
        gateway = path.startswith("/v1/")
        for method, operation in operations.items():
            responses = operation.setdefault("responses", {})
            responses.pop("422", None)
            envelope = "OpenAIError" if gateway else "SentraraError"
            for status in _GATEWAY_ERRORS if gateway else _API_ERRORS:
                responses.setdefault(status, _error_response(envelope))
            write = method.upper() not in ("GET", "HEAD", "OPTIONS")
            if gateway:
                operation["security"] = [{"applicationKey": []}]
            elif sessions.get((method.upper(), path)):
                operation["security"] = [{"session": [], "csrf": []} if write else {"session": []}]
            else:
                operation["security"] = [{"csrf": []}] if write else []
    chat = spec["paths"].get("/v1/chat/completions", {}).get("post")
    if chat:
        # `stream: true` answers as server-sent events.
        chat["responses"]["200"]["content"]["text/event-stream"] = {
            "schema": {
                "type": "object",
                "required": ["data"],
                "properties": {"data": {"type": "string"}, "event": {"type": "string"}},
            }
        }
    exports = spec["paths"].get("/api/v1/exports", {}).get("post")
    if exports:
        # Large exports are built by the worker: queued, 202.
        exports["responses"]["202"] = {
            "description": "Queued; the worker builds it",
            "content": exports["responses"]["200"]["content"],
        }
    download = spec["paths"].get("/api/v1/exports/{export_id}/download", {}).get("get")
    if download:
        download["responses"]["200"]["content"] = {
            "application/zip": {"schema": {"type": "string", "format": "binary"}},
            "application/json": {"schema": {}},
        }
    _cap(spec["components"]["schemas"], "key_rate_limit_rpm", get_settings().max_rate_limit_rpm)
    spec["components"]["schemas"].pop("HTTPValidationError", None)
    spec["components"]["schemas"].pop("ValidationError", None)
    return spec


def install(app: FastAPI) -> None:
    def openapi() -> dict[str, Any]:
        if app.openapi_schema is None:
            app.openapi_schema = describe(app)
        return app.openapi_schema

    app.openapi = openapi  # type: ignore[method-assign]
