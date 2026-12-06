"""Production refuses to start on configuration that is unsafe even though it
would work: signup open, the database's default password, Redis without one.
Each is checked in the settings, so the process exits before it serves anything."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.core.config import Settings
from tests.production import DATABASE_URL, REDIS_URL, ready

ROOT = Path(__file__).resolve().parents[1]


def test_a_complete_production_configuration_starts() -> None:
    Settings(**ready())


def test_signup_open_is_refused() -> None:
    with pytest.raises(ValidationError, match="SIGNUP_SECRET"):
        Settings(**ready(signup_secret=""))


@pytest.mark.parametrize(
    "password",
    ["sentrara", "dev-gateway-local-password-x", "too-short-pass"],
)
def test_a_default_or_short_database_password_is_refused(password: str) -> None:
    url = DATABASE_URL.replace("q" * 32, password)
    with pytest.raises(ValidationError, match="database password"):
        Settings(**ready(database_url=url))


def test_redis_without_a_password_is_refused() -> None:
    with pytest.raises(ValidationError, match="Redis password"):
        Settings(**ready(redis_url="redis://redis:6379"))


def test_each_process_is_asked_only_for_what_it_holds() -> None:
    keyless = {"credential_key": None, "checkpoint_key": None, "signup_secret": ""}
    Settings(**ready(process="simulator", **keyless))
    Settings(**ready(process="ops", redis_url="redis://redis:6379", **keyless))
    # Migrations touch no Redis.
    Settings(**ready(process="migrate", redis_url="redis://redis:6379", **keyless))
    # The worker holds keys but takes no signups.
    Settings(**ready(process="worker", signup_secret=""))
    for process in ("simulator", "ops", "migrate", "worker"):
        with pytest.raises(ValidationError, match="database password"):
            Settings(**ready(process=process, database_url=DATABASE_URL.replace("q" * 32, "x")))


def test_development_keeps_its_defaults() -> None:
    Settings(_env_file=None, env="development")


def _start(**env: str) -> subprocess.CompletedProcess[str]:
    """The settings loaded the way a container loads them: from its environment."""
    clean = {k: v for k, v in os.environ.items() if not k.isupper() or k in {"PATH", "HOME"}}
    return subprocess.run(
        [sys.executable, "-c", "from app.core.config import get_settings; get_settings()"],
        cwd=ROOT / "tests",  # no .env here
        env={**clean, "PYTHONPATH": str(ROOT), **env},
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_a_production_process_exits_with_a_plain_message() -> None:
    base = {
        "ENV": "production",
        "DATABASE_URL": DATABASE_URL,
        "REDIS_URL": REDIS_URL,
        "SIGNUP_SECRET": "s" * 32,
        "CREDENTIAL_KEY": "ab" * 32,
        "CHECKPOINT_KEY": "ab" * 32,
    }
    assert _start(**base).returncode == 0
    for change, expected in (
        ({"SIGNUP_SECRET": ""}, "SIGNUP_SECRET"),
        ({"DATABASE_URL": DATABASE_URL.replace("q" * 32, "sentrara")}, "default database"),
        ({"REDIS_URL": "redis://redis:6379"}, "Redis password"),
    ):
        run = _start(**{**base, **change})
        assert run.returncode != 0
        assert expected in run.stderr
