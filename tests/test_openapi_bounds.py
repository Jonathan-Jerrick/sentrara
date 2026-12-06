"""Every request value the OpenAPI document describes is bounded: integers on
both sides within int32 (the narrowest integer column), numbers with a maximum,
strings and arrays with a maximum length. An unbounded integer once reached
Postgres as a 13-digit sandbox version and crashed the request with a 500.

Strings that are enums, UUIDs or dates are bounded by their format. The chat
completions body is read by hand, not described here; its limits are tested in
test_hardening.py."""

from __future__ import annotations

from typing import Any

from app.main import create_app

INT32 = 2**31 - 1
BOUNDED_FORMATS = {"uuid", "date", "date-time"}


def _unbounded(schema: dict[str, Any]) -> str | None:
    """Why this one schema node lets a value through unbounded, or None."""
    kind = schema.get("type")
    if kind == "integer":
        low = schema.get("minimum", schema.get("exclusiveMinimum"))
        high = schema.get("maximum", schema.get("exclusiveMaximum"))
        if low is None or high is None:
            return "integer without both bounds"
        if high > INT32 or low < -INT32 - 1:
            return "integer bounds wider than int32"
    elif kind == "number":
        if schema.get("maximum") is None and schema.get("exclusiveMaximum") is None:
            return "number without a maximum"
    elif kind == "string":
        bounded = (
            "enum" in schema
            or "const" in schema
            or schema.get("format") in BOUNDED_FORMATS
            or "maxLength" in schema
        )
        if not bounded:
            return "string without a maximum length"
    elif kind == "array" and "maxItems" not in schema:
        return "array without a maximum length"
    return None


def _problems() -> list[str]:
    spec = create_app().openapi()
    schemas = spec.get("components", {}).get("schemas", {})
    found: list[str] = []

    def resolve(schema: dict[str, Any]) -> dict[str, Any]:
        while "$ref" in schema:
            schema = schemas[schema["$ref"].rsplit("/", 1)[-1]]
        return schema

    def walk(schema: dict[str, Any], where: str) -> None:
        schema = resolve(schema)
        for key in ("anyOf", "oneOf", "allOf"):
            for part in schema.get(key, []):
                walk(part, where)
        if problem := _unbounded(schema):
            found.append(f"{where}: {problem}")
        if schema.get("type") == "array":
            walk(schema.get("items", {}), f"{where}[]")
        for name, part in schema.get("properties", {}).items():
            walk(part, f"{where}.{name}")
        extra = schema.get("additionalProperties")
        if isinstance(extra, dict):
            walk(extra, f"{where}.*")

    for path, operations in spec["paths"].items():
        for method, operation in operations.items():
            label = f"{method.upper()} {path}"
            for parameter in operation.get("parameters", []):
                walk(
                    parameter.get("schema", {}),
                    f"{label} {parameter['in']}:{parameter['name']}",
                )
            for media in operation.get("requestBody", {}).get("content", {}).values():
                walk(media.get("schema", {}), f"{label} body")
    return found


def test_every_request_value_is_bounded() -> None:
    assert _problems() == []
