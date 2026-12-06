"""Every request body refuses fields it does not know, rather than silently
ignoring them: a client that misspells `ip_allowlist` must hear about it, and a
field added later cannot be set by a caller who guessed its name early."""

from __future__ import annotations

import typing
from typing import Any

from fastapi.routing import APIRoute
from pydantic import BaseModel

from app.main import create_app


def _models(annotation: Any) -> list[type[BaseModel]]:
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return [annotation]
    return [m for arg in typing.get_args(annotation) for m in _models(arg)]


def _lenient(model: type[BaseModel], seen: set[type[BaseModel]]) -> list[str]:
    if model in seen:
        return []
    seen.add(model)
    out = [] if model.model_config.get("extra") == "forbid" else [model.__qualname__]
    for field in model.model_fields.values():
        for nested in _models(field.annotation):
            out += _lenient(nested, seen)
    return out


def test_every_request_body_forbids_unknown_fields() -> None:
    lenient: set[str] = set()
    seen: set[type[BaseModel]] = set()
    for route in create_app().routes:
        if not isinstance(route, APIRoute):
            continue
        for param in route.dependant.body_params:
            for model in _models(param.field_info.annotation):
                lenient.update(_lenient(model, seen))
    assert not lenient, sorted(lenient)
