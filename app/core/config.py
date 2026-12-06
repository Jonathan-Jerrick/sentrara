"""Settings, validated once at startup. Development defaults run a clone with one
command; production refuses to start without its security-critical values."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal
from urllib.parse import unquote, urlsplit

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore", case_sensitive=False
    )

    env: Literal["development", "staging", "production"] = "development"
    # Which process this is, so production asks each only for what it holds: the
    # simulator, migrations and the operator command hold no keys.
    process: Literal["service", "worker", "simulator", "migrate", "ops"] = "service"
    service_name: str = "sentrara"
    version: str = "1.0.0"
    log_level: Literal["debug", "info", "warning", "error"] = "info"

    database_url: str = "postgresql+asyncpg://sentrara:sentrara@postgres:5432/sentrara"
    db_pool_size: int = Field(default=10, ge=1, le=100)
    db_max_overflow: int = Field(default=10, ge=0, le=100)

    # One Redis instance, four logical databases, separated so that clearing one
    # feature's keys cannot touch another's. The instance runs `noeviction`, and
    # everything disposable here carries its own TTL.
    redis_url: str = "redis://redis:6379"
    redis_db_cache: int = 0
    redis_db_ratelimit: int = 1
    redis_db_stream: int = 2
    redis_db_idempotency: int = 3
    redis_db_segments: int = 4

    # 64 hex characters. Encrypts tenant-held provider credentials at rest.
    credential_key: str | None = None
    # Signs ledger checkpoints. Held outside the database on purpose: a
    # checkpoint the database could regenerate would prove nothing about the
    # database.
    checkpoint_key: str | None = None
    # 64 hex characters. Wraps each consenting customer's data key, which seals
    # their training text. Separate from credential_key and never in the
    # database; production refuses to start with training on and no key.
    training_key: str | None = None
    # The code a new organisation must give to sign up. Production refuses to
    # start without one: Sentrara is invite-only.
    signup_secret: str = ""
    # Development only: the seed connects this Groq key to Customer Support Bot.
    dev_provider_key_groq: str = ""

    # --- sessions -------------------------------------------------------------
    # A session ends at whichever comes first: this long after sign-in, or this
    # long without a request. The roles that can change who holds power or
    # where data goes get the short idle limit.
    session_absolute_s: int = Field(default=7 * 86_400, ge=1, le=90 * 86_400)
    session_idle_privileged_s: int = Field(default=30 * 60, ge=1, le=86_400)
    session_idle_s: int = Field(default=8 * 3_600, ge=1, le=7 * 86_400)
    # How recently a two-factor code must have been entered for a sensitive action.
    step_up_s: int = Field(default=10 * 60, ge=1, le=86_400)
    # Per (member, address): stops one host guessing one password.
    max_failed_logins: int = Field(default=8, ge=3, le=50)
    lockout_minutes: int = Field(default=15, ge=1, le=1440)
    # Per account, across every address: a guesser with many addresses gets no
    # fresh tries. The lock doubles on each repeat up to the maximum.
    account_max_failures: int = Field(default=10, ge=3, le=100)
    account_failure_window_s: int = Field(default=15 * 60, ge=10, le=86_400)
    account_lock_s: int = Field(default=15 * 60, ge=1, le=86_400)
    account_lock_max_s: int = Field(default=4 * 3_600, ge=1, le=7 * 86_400)
    # Past this many failures on one account within an hour, a security incident opens.
    account_incident_failures: int = Field(default=20, ge=3, le=10_000)

    # --- gateway --------------------------------------------------------------
    upstream_timeout_s: float = 120.0
    upstream_connect_timeout_s: float = 10.0
    # A chat request body over this is refused (413) before it is read whole or
    # parsed. Three concurrent 1.2 MB bodies take an uncapped gateway down.
    max_body_bytes: int = Field(default=262_144, ge=1_024, le=2_000_000)
    # A body over this is a large request; each key may have only this many in
    # flight at once (429 past it), since one costs a hundred small ones in memory.
    large_request_bytes: int = Field(default=32_768, ge=1_024, le=2_000_000)
    large_requests_per_key: int = Field(default=2, ge=1, le=100)
    max_concurrent_upstream: int = 256

    # Requests per minute per gateway key: each application sets its own, by
    # default this, never above the platform's maximum.
    default_rate_limit_rpm: int = Field(default=600, ge=1, le=100_000)
    max_rate_limit_rpm: int = Field(default=6_000, ge=1, le=1_000_000)
    # An allowance reservation outlives its call by this much at most, so a
    # gateway that dies mid-call cannot hold a customer's tokens for long.
    allowance_reservation_ttl_s: int = Field(default=600, ge=30, le=86_400)
    # The answer cap reserved when neither the request nor the application sets one,
    # and the least a lowered cap may be before the call is refused instead.
    default_answer_cap_tokens: int = Field(default=1_024, ge=16, le=100_000)
    min_answer_cap_tokens: int = Field(default=64, ge=1, le=10_000)
    # How long a completed call stays replayable by its Idempotency-Key.
    idempotency_ttl_s: int = Field(default=86_400, ge=60, le=604_800)
    # How long the recorder may block the response before it gives up and drops
    # the record rather than the request. Recording must never cost a caller
    # their answer.
    record_enqueue_timeout_ms: int = Field(default=50, ge=1, le=5_000)
    # Records queued and not yet written by the worker, past which the gateway
    # refuses new calls (503) rather than let Redis fill: a record is about 3 KB
    # and Redis is capped at 96 MB, so the stream must never approach 30,000.
    record_backlog_limit: int = Field(default=10_000, ge=10, le=1_000_000)
    # Fail closed on age as well as count: once the oldest unwritten record is
    # this old the gateway refuses new calls (503). At demo traffic the count
    # cap alone was hours away while suspension and the ledger were blind.
    record_backlog_max_age_s: float = Field(default=600, ge=1, le=86_400)
    # The gateway's watch on the worker: a heartbeat older than this is a worker
    # not running, and an unwritten record older than the second opens its
    # incident; either turns the public /status to 503.
    worker_stale_s: float = Field(default=60, ge=1, le=3_600)
    record_backlog_alert_s: float = Field(default=180, ge=1, le=86_400)
    # The tier-1 detector budget per side of a call: this many ms for text up
    # to `tier1_budget_base_tokens`, growing per extra token, to a cap. A fixed
    # budget dropped the checks on long messages, so padding hid an attack.
    tier1_budget_ms: float = Field(default=250.0, ge=10, le=10_000)
    # Measured: the injection classifier's windows cost about 2 ms a token.
    tier1_budget_ms_per_token: float = Field(default=2.0, ge=0, le=100)
    tier1_budget_cap_ms: float = Field(default=1_500.0, ge=10, le=30_000)
    tier1_budget_base_tokens: int = Field(default=100, ge=0, le=100_000)

    # Where staff reach the website; alert messages link to it.
    public_url: str = "http://localhost:8080"
    # Development only: lets webhooks and alert channels post over plain http to
    # localhost, for a receiver on the same machine. Refused in production.
    outbound_allow_localhost_http: bool = False

    # The interactive API explorer publishes the full shape of an authenticated
    # API to anyone who finds the path, so it is off unless deliberately asked
    # for. Nothing in the console links to it.
    enable_docs: bool = False

    @field_validator("database_url")
    @classmethod
    def _async_driver(cls, value: str) -> str:
        """Accept the URL a hosting provider actually hands you.

        Without the driver suffix the failure is `ModuleNotFoundError: psycopg2`,
        which points at a package nobody asked for instead of at the URL.
        """
        if value.startswith("postgres://"):
            value = value.replace("postgres://", "postgresql://", 1)
        if value.startswith("postgresql://"):
            value = value.replace("postgresql://", "postgresql+asyncpg://", 1)
        return value

    @field_validator("credential_key", "checkpoint_key", "training_key")
    @classmethod
    def _valid_key(cls, value: str | None) -> str | None:
        if value and (len(value) != 64 or not all(c in "0123456789abcdefABCDEF" for c in value)):
            raise ValueError(
                "keys must be 64 hexadecimal characters. Generate one with: openssl rand -hex 32"
            )
        return value

    @model_validator(mode="after")
    def _limits_fit(self) -> Settings:
        if self.default_rate_limit_rpm > self.max_rate_limit_rpm:
            raise ValueError("default_rate_limit_rpm cannot exceed max_rate_limit_rpm.")
        return self

    @model_validator(mode="after")
    def _production_is_stricter(self) -> Settings:
        if self.env != "production":
            return self
        # Every process that connects checks its own credentials.
        if problem := weak_database_password(self.database_url):
            raise ValueError(problem)
        if self.process not in ("migrate", "ops") and not redis_password(self.redis_url):
            raise ValueError(
                "env=production requires a Redis password: start Redis with requirepass and "
                "put the password in REDIS_URL (redis://:<password>@redis:6379)."
            )
        if self.process == "service" and not self.signup_secret:
            raise ValueError(
                "env=production requires SIGNUP_SECRET. Sentrara is invite-only: a new "
                "organisation must give this code to sign up. Generate one with: "
                "openssl rand -hex 16"
            )
        if self.process not in ("service", "worker"):
            return self
        if not self.credential_key:
            raise ValueError(
                "env=production requires credential_key. Tenant provider keys are "
                "encrypted at rest with it. Generate one with: openssl rand -hex 32"
            )
        if not self.checkpoint_key:
            raise ValueError(
                "env=production requires checkpoint_key. Without it the ledger has no "
                "evidence that survives write access to its own database. Generate one "
                "with: openssl rand -hex 32"
            )
        if self.outbound_allow_localhost_http:
            raise ValueError(
                "outbound_allow_localhost_http is for development; production webhooks "
                "and alert channels are https only."
            )
        return self

    @property
    def is_production(self) -> bool:
        return self.env == "production"

    @property
    def secure_cookies(self) -> bool:
        """Off in development so the console works over plain HTTP on a laptop."""
        return self.env != "development"

    def cookie_name(self, base: str) -> str:
        """`__Host-` wherever cookies are Secure. A browser then refuses the cookie
        unless it is Secure, Path=/ and has no Domain, so a sibling hostname (Demo
        Lender's) cannot set or overwrite it, which would defeat double-submit
        CSRF."""
        return f"__Host-{base}" if self.secure_cookies else base

    def warnings(self) -> list[str]:
        """Legal, possibly intended, and worth seeing on /ready."""
        out: list[str] = []
        if not self.is_production:
            return out
        if self.enable_docs:
            out.append("The interactive API explorer is enabled in production.")
        return out


# Passwords the compose files and examples ship with, refused in production
# whatever their length.
KNOWN_DEFAULT_PASSWORDS = frozenset({"sentrara", "postgres", "password", "changeme"})
MIN_DATABASE_PASSWORD = 20


def weak_database_password(url: str) -> str | None:
    """Why this connection string's password is not fit for production, if it is not."""
    password = unquote(urlsplit(url).password or "")
    if password in KNOWN_DEFAULT_PASSWORDS or password.startswith("dev-"):
        return (
            "env=production refuses the default database password. Set a generated one "
            "(openssl rand -hex 24) for this role."
        )
    if len(password) < MIN_DATABASE_PASSWORD:
        return (
            f"env=production requires a database password of at least "
            f"{MIN_DATABASE_PASSWORD} characters for this role."
        )
    return None


def redis_password(url: str) -> str:
    return unquote(urlsplit(url).password or "")


@lru_cache
def get_settings() -> Settings:
    return Settings()
