"""The Connect page's API reference names only routes that exist, with their
methods: a persona tried `/api/v1/review`, which is not one."""

from __future__ import annotations

import re
from pathlib import Path

from fastapi.routing import APIRoute

from app.main import create_app

REFERENCE = Path(__file__).resolve().parents[1] / "console" / "src" / "lib" / "apiReference.ts"


def _shape(path: str) -> str:
    return re.sub(r"\{[^}]+\}", "{}", path)


def test_every_path_in_the_api_reference_is_a_real_route() -> None:
    listed = re.findall(r'method: "([A-Z]+)", path: "([^"]+)"', REFERENCE.read_text())
    assert len(listed) >= 15
    routes = {
        (method, _shape(route.path_format))
        for route in create_app().routes
        if isinstance(route, APIRoute)
        for method in route.methods
    }
    missing = [(m, p) for m, p in listed if (m, _shape(p)) not in routes]
    assert not missing, missing
    assert ("GET", "/api/v1/review") not in routes
