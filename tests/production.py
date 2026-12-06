"""Settings a production process would start with, for tests that change one thing."""

from __future__ import annotations

from typing import Any

KEY = "ab" * 32
DATABASE_URL = "postgresql+asyncpg://sentrara_gateway:" + "q" * 32 + "@postgres:5432/sentrara"
REDIS_URL = "redis://:" + "r" * 32 + "@redis:6379"


def ready(**overrides: Any) -> dict[str, Any]:
    values: dict[str, Any] = {
        "_env_file": None,
        "env": "production",
        "database_url": DATABASE_URL,
        "redis_url": REDIS_URL,
        "signup_secret": "s" * 32,
        "credential_key": KEY,
        "checkpoint_key": KEY,
    }
    values.update(overrides)
    return values
