"""The data model. Seven schemas split by how the data behaves: identity, governance,
ledger (append-only, hash-chained), telemetry (rebuildable), audit (hash-chained),
privacy and operations (webhooks, alerts, incidents, exports). No readable message
text anywhere: the training store holds ciphertext only."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from decimal import Decimal
from enum import StrEnum
from typing import Any, ClassVar

from sqlalchemy import (
    ARRAY,
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Identity,
    Index,
    Integer,
    LargeBinary,
    Numeric,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

SCHEMAS = ("identity", "governance", "ledger", "telemetry", "audit", "privacy", "operations")


class Role(StrEnum):
    OWNER = "owner"
    ADMIN = "admin"
    DEVELOPER = "developer"
    SECURITY_ANALYST = "security_analyst"
    PRIVACY_OFFICER = "privacy_officer"
    SUPPORT_AGENT = "support_agent"
    VIEWER = "viewer"


ROLES = tuple(role.value for role in Role)
USE_CASES = ("customer_facing", "internal", "decision_support")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({','.join(repr(v) for v in values)})"


class Base(DeclarativeBase):
    type_annotation_map: ClassVar[dict[Any, Any]] = {
        dict[str, Any]: JSONB,
        list[str]: ARRAY(Text),
    }


def _pk() -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)


def _org() -> Mapped[uuid.UUID]:
    return mapped_column(
        ForeignKey("identity.organizations.id", ondelete="CASCADE"), nullable=False
    )


def _created() -> Mapped[datetime]:
    return mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


def _app_fk(name: str) -> ForeignKeyConstraint:
    return ForeignKeyConstraint(
        ["application_id", "organization_id"],
        ["identity.applications.id", "identity.applications.organization_id"],
        name=name,
        ondelete="CASCADE",
    )


# ---------------------------------------------------------------------------
# identity
# ---------------------------------------------------------------------------


class Organization(Base, TimestampMixin):
    """The company, and the tenant boundary. One ledger chain each."""

    __tablename__ = "organizations"
    __table_args__ = (
        UniqueConstraint("slug", name="uq_organizations_slug"),
        CheckConstraint("retention_days >= 0", name="ck_organizations_retention"),
        CheckConstraint("training_retention_days >= 0", name="ck_organizations_training_retention"),
        {"schema": "identity"},
    )

    id: Mapped[uuid.UUID] = _pk()
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    slug: Mapped[str] = mapped_column(String(64), nullable=False)
    # Call metadata, a year by default: the DPDP Rules 2025 expect a year of
    # processing logs.
    retention_days: Mapped[int] = mapped_column(Integer, default=365, nullable=False)
    # Off by default: Sentrara is the company's processor and may use its
    # customers' text only when the company says so.
    training_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    training_retention_days: Mapped[int] = mapped_column(Integer, default=180, nullable=False)
    # A Privacy officer's latest recommendation on the two settings above; the
    # Owner decides.
    privacy_recommendation: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    # Rupees per dollar for showing cost in INR, set by an Owner with the date it
    # held; no exchange-rate service is called.
    inr_per_usd: Mapped[Decimal | None] = mapped_column(Numeric(10, 4))
    inr_rate_as_of: Mapped[date | None] = mapped_column(Date)


class Member(Base, TimestampMixin):
    """A person at the company, with exactly one role."""

    __tablename__ = "members"
    __table_args__ = (
        # Global, not per organisation: sign-in takes a username and nothing
        # that says which company it belongs to. Stored lowercased.
        UniqueConstraint("username", name="uq_members_username"),
        UniqueConstraint("id", "organization_id", name="uq_members_id_org"),
        CheckConstraint(_in("role", ROLES), name="ck_members_role"),
        CheckConstraint("status IN ('active','removed')", name="ck_members_status"),
        # An empty hash would be a member no password can be checked against.
        CheckConstraint("password_hash <> ''", name="ck_members_password_hash"),
        Index("ix_members_org_status", "organization_id", "status"),
        {"schema": "identity"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    username: Mapped[str] = mapped_column(String(39), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(24), nullable=False)
    # Removal is a status, not a delete, so audit events and policy authorship
    # keep pointing at the person who did them.
    status: Mapped[str] = mapped_column(String(16), default="active", nullable=False)

    # AES-256-GCM under CREDENTIAL_KEY. Present but not enabled means enrolment
    # was started and not yet confirmed with a code.
    totp_secret_ciphertext: Mapped[str | None] = mapped_column(Text)
    totp_secret_nonce: Mapped[str | None] = mapped_column(String(64))
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # The last accepted 30-second step, so an observed code cannot be replayed
    # inside its own validity window.
    totp_last_step: Mapped[int | None] = mapped_column(BigInteger)
    # Two-factor is required for this member whatever their role: set when they
    # first enrol and kept through a reset, so a reset forces re-enrolment
    # rather than quietly turning the second factor off.
    totp_enforced: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class MemberSession(Base):
    """A signed-in browser.

    Server side rather than a self-contained token, so signing out and revoking
    a stolen session take effect on the next request.
    """

    __tablename__ = "member_sessions"
    __table_args__ = (
        ForeignKeyConstraint(
            ["member_id", "organization_id"],
            ["identity.members.id", "identity.members.organization_id"],
            name="fk_member_sessions_member",
            ondelete="CASCADE",
        ),
        Index("ix_member_sessions_member_active", "member_id", "revoked_at"),
        {"schema": "identity"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    member_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    # SHA-256 of the cookie value, so a leaked backup holds nothing replayable.
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    created_at: Mapped[datetime] = _created()
    last_seen_at: Mapped[datetime] = _created()
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ip: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    user_agent: Mapped[str] = mapped_column(String(400), default="", nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # When a two-factor code was last entered on this session (sign-in counts):
    # sensitive actions need one within the last few minutes.
    stepped_up_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class LoginFailure(Base):
    """Consecutive failed sign-ins for one member from one address.

    Per address rather than per account, so someone who knows a username cannot
    lock its owner out from somewhere else.
    """

    __tablename__ = "login_failures"
    __table_args__ = (
        ForeignKeyConstraint(
            ["member_id", "organization_id"],
            ["identity.members.id", "identity.members.organization_id"],
            name="fk_login_failures_member",
            ondelete="CASCADE",
        ),
        {"schema": "identity"},
    )

    member_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    ip: Mapped[str] = mapped_column(String(64), primary_key=True)
    organization_id: Mapped[uuid.UUID] = _org()
    failures: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = _created()


class AccountLock(Base):
    """Failed sign-ins on one account from every address together.

    The per-address row above lets a guesser with many addresses start fresh on
    each; this one does not. A lock answers exactly like a wrong password.
    """

    __tablename__ = "account_locks"
    __table_args__ = (
        ForeignKeyConstraint(
            ["member_id", "organization_id"],
            ["identity.members.id", "identity.members.organization_id"],
            name="fk_account_locks_member",
            ondelete="CASCADE",
        ),
        {"schema": "identity"},
    )

    member_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    organization_id: Mapped[uuid.UUID] = _org()
    window_started_at: Mapped[datetime] = _created()
    failures: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # How many locks in a row, each twice the last; reset a day after the last one.
    level: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_locked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    hour_started_at: Mapped[datetime] = _created()
    hour_failures: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    incident_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class PasswordReset(Base):
    """A one-time link an Owner or Admin issues for a member who cannot sign in."""

    __tablename__ = "password_resets"
    __table_args__ = (
        ForeignKeyConstraint(
            ["member_id", "organization_id"],
            ["identity.members.id", "identity.members.organization_id"],
            name="fk_password_resets_member",
            ondelete="CASCADE",
        ),
        Index("ix_password_resets_member", "member_id"),
        {"schema": "identity"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    member_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = _created()
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SignupCode(Base):
    """A one-time signup code an operator mints on the server, so a check run
    can create its organisations without ever holding SIGNUP_SECRET."""

    __tablename__ = "signup_codes"
    __table_args__ = ({"schema": "identity"},)

    id: Mapped[uuid.UUID] = _pk()
    code_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = _created()
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Invite(Base):
    """A one-time link an Owner or Admin copies and sends. Nothing is emailed."""

    __tablename__ = "invites"
    __table_args__ = (
        CheckConstraint(_in("role", ROLES), name="ck_invites_role"),
        Index("ix_invites_org", "organization_id"),
        {"schema": "identity"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    role: Mapped[str] = mapped_column(String(24), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = _created()
    accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    accepted_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Application(Base, TimestampMixin):
    """One AI feature the company runs, e.g. its customer support bot."""

    __tablename__ = "applications"
    __table_args__ = (
        UniqueConstraint("organization_id", "slug", name="uq_applications_org_slug"),
        # The target of every composite foreign key below.
        UniqueConstraint("id", "organization_id", name="uq_applications_id_org"),
        CheckConstraint(_in("use_case", USE_CASES), name="ck_applications_use_case"),
        CheckConstraint("latency_budget_ms > 0", name="ck_applications_latency"),
        CheckConstraint("monthly_budget_usd >= 0", name="ck_applications_budget"),
        CheckConstraint("default_monthly_allowance_tokens >= 0", name="ck_applications_allowance"),
        CheckConstraint("history_token_budget >= 0", name="ck_applications_history"),
        CheckConstraint("max_answer_tokens >= 0", name="ck_applications_answer"),
        CheckConstraint("customer_rpm_limit >= 0", name="ck_applications_customer_rpm"),
        CheckConstraint("top_up_limit_tokens >= 0", name="ck_applications_top_up_limit"),
        CheckConstraint("key_rate_limit_rpm > 0", name="ck_applications_key_rate"),
        CheckConstraint(
            "stream_window_chars BETWEEN 20 AND 4000", name="ck_applications_stream_window"
        ),
        {"schema": "identity"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    slug: Mapped[str] = mapped_column(String(64), nullable=False)
    use_case: Mapped[str] = mapped_column(String(24), default="customer_facing", nullable=False)
    latency_budget_ms: Mapped[int] = mapped_column(Integer, default=250, nullable=False)
    # Empty means any model the provider serves.
    allowed_models: Mapped[list[str]] = mapped_column(
        ARRAY(Text), default=list, server_default="{}", nullable=False
    )
    topic_scope: Mapped[list[str]] = mapped_column(
        ARRAY(Text), default=list, server_default="{}", nullable=False
    )
    # Questions a customer would really ask, scored alongside the topics: the
    # topic descriptions alone caught 3% of off-topic messages at a 1% false-
    # block rate, with examples 47%.
    topic_examples: Mapped[list[str]] = mapped_column(
        ARRAY(Text), default=list, server_default="{}", nullable=False
    )
    # Words the entity recogniser must never redact in this application: a
    # product or branch name that reads like a person or a place.
    never_redact_words: Mapped[list[str]] = mapped_column(
        ARRAY(Text), default=list, server_default="{}", nullable=False
    )
    # Refused before the provider is called. Zero means no ceiling, a
    # deliberate setting rather than a limit of nothing.
    monthly_budget_usd: Mapped[Decimal] = mapped_column(
        Numeric(10, 4), default=Decimal("5.0000"), nullable=False
    )
    default_monthly_allowance_tokens: Mapped[int] = mapped_column(
        Integer, default=50_000, nullable=False
    )
    history_token_budget: Mapped[int] = mapped_column(Integer, default=4_000, nullable=False)
    max_answer_tokens: Mapped[int] = mapped_column(Integer, default=600, nullable=False)
    cache_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # Refuse a call with no customer id (400 customer_required): without one,
    # allowances, suspensions, history and disputes cannot apply.
    require_customer_id: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    # Requests per minute for one customer. Zero means no per-customer limit.
    customer_rpm_limit: Mapped[int] = mapped_column(Integer, default=60, nullable=False)
    # Requests per minute for each of the application's keys, never above the
    # platform's maximum. Always on: an unlimited key is not a production value.
    key_rate_limit_rpm: Mapped[int] = mapped_column(Integer, default=600, nullable=False)
    # The most a Support agent may top up one customer in one month.
    top_up_limit_tokens: Mapped[int] = mapped_column(Integer, default=10_000, nullable=False)
    # Characters of a streamed answer held back and scanned before release.
    stream_window_chars: Mapped[int] = mapped_column(Integer, default=200, nullable=False)
    # Token optimisations, each switchable. The cache is `cache_enabled` above.
    trim_history: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    dedupe_documents: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    cap_answer_length: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    default_reasoning_effort: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class ProviderConnection(Base, TimestampMixin):
    """An application's own upstream key, encrypted at rest.

    Only encrypted: it is no longer a sign-in credential, so nothing needs to
    look it up by value and there is no hash beside it.
    """

    __tablename__ = "provider_connections"
    __table_args__ = (
        _app_fk("fk_provider_connections_application"),
        UniqueConstraint("application_id", name="uq_provider_connections_application"),
        {"schema": "identity"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    application_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    base_url: Mapped[str] = mapped_column(String(400), default="", nullable=False)
    default_model: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    # AES-256-GCM. Decrypted only after a request has passed its checks.
    ciphertext: Mapped[str] = mapped_column(Text, nullable=False)
    nonce: Mapped[str] = mapped_column(String(64), nullable=False)
    key_hint: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    last_check: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    # Whether an Admin has confirmed Zero Data Retention is on at the provider.
    # Recorded, not checked: no provider exposes it through its API.
    zero_data_retention: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    zdr_confirmed_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    zdr_confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ApiKey(Base):
    """What the company's backend sends to reach the gateway."""

    __tablename__ = "api_keys"
    __table_args__ = (
        _app_fk("fk_api_keys_application"),
        CheckConstraint("mode IN ('live','test')", name="ck_api_keys_mode"),
        Index("ix_api_keys_application_active", "application_id", "revoked_at"),
        {"schema": "identity"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    application_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    mode: Mapped[str] = mapped_column(String(8), default="live", nullable=False)
    # SHA-256 of the raw key, shown once and not recoverable.
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(32), nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Normalised CIDRs. Empty means any address.
    ip_allowlist: Mapped[list[str]] = mapped_column(
        ARRAY(Text), default=list, server_default="{}", nullable=False
    )
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Disabled rather than deleted: "what could this key reach, and when did
    # it stop" is asked about keys that no longer work.
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _created()


class MemberApplication(Base):
    """An application a member is assigned to. Only Support's access depends on it
    ("Own application"): unassigned, an application does not exist for them."""

    __tablename__ = "member_applications"
    __table_args__ = (
        ForeignKeyConstraint(
            ["member_id", "organization_id"],
            ["identity.members.id", "identity.members.organization_id"],
            name="fk_member_applications_member",
            ondelete="CASCADE",
        ),
        _app_fk("fk_member_applications_application"),
        Index("ix_member_applications_application", "application_id"),
        {"schema": "identity"},
    )

    member_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    application_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    organization_id: Mapped[uuid.UUID] = _org()
    assigned_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    assigned_at: Mapped[datetime] = _created()


class EndUser(Base):
    """One of the company's customers, known only by the company's own id."""

    __tablename__ = "end_users"
    __table_args__ = (
        _app_fk("fk_end_users_application"),
        UniqueConstraint("application_id", "external_id", name="uq_end_users_application_ext"),
        CheckConstraint(
            "allowance_override IS NULL OR allowance_override >= 0",
            name="ck_end_users_allowance",
        ),
        {"schema": "identity"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    application_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    external_id: Mapped[str] = mapped_column(String(200), nullable=False)
    consent_training: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    allowance_override: Mapped[int | None] = mapped_column(Integer)
    suspended_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    suspension_reason: Mapped[str | None] = mapped_column(String(200))
    # Who set the suspension: a policy's suspend action or a member.
    suspended_by_policy_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("governance.policies.id", ondelete="SET NULL")
    )
    suspended_by_member_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    # When a suspension a policy set was last lifted, by policy id: that
    # policy's history conditions count only calls after it.
    history_since: Mapped[dict[str, Any]] = mapped_column(
        JSONB, default=dict, server_default="{}", nullable=False
    )
    # Training consent withdrawn through a data request. Sticky: a later
    # consent header does not undo it.
    consent_withdrawn_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    first_seen_at: Mapped[datetime] = _created()
    last_seen_at: Mapped[datetime] = _created()


class AllowanceTopUp(Base):
    """Extra tokens granted to one customer for one month, and by whom."""

    __tablename__ = "allowance_top_ups"
    __table_args__ = (
        _app_fk("fk_allowance_top_ups_application"),
        CheckConstraint("tokens > 0", name="ck_allowance_top_ups_tokens"),
        Index("ix_allowance_top_ups_end_user_month", "end_user_id", "month"),
        {"schema": "identity"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    application_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    end_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("identity.end_users.id", ondelete="CASCADE"), nullable=False
    )
    # The first day of the IST month the tokens belong to.
    month: Mapped[date] = mapped_column(Date, nullable=False)
    tokens: Mapped[int] = mapped_column(Integer, nullable=False)
    reason: Mapped[str] = mapped_column(String(200), default="", nullable=False)
    granted_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    at: Mapped[datetime] = _created()


# ---------------------------------------------------------------------------
# governance
# ---------------------------------------------------------------------------


POLICY_STATES = ("draft", "shadow", "awaiting_approval", "enforce", "off")


class Policy(Base, TimestampMixin):
    """A rule set, its scope (null application = whole organisation) and lifecycle.
    `mode`/`version`/`definition` are the latest revision; `enforced_*` the approved one acting on calls."""

    __tablename__ = "policies"
    __table_args__ = (
        _app_fk("fk_policies_application"),
        UniqueConstraint("organization_id", "name", name="uq_policies_org_name"),
        CheckConstraint(_in("mode", POLICY_STATES), name="ck_policies_mode"),
        Index("ix_policies_org_app_mode", "organization_id", "application_id", "mode"),
        {"schema": "governance"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    application_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))

    name: Mapped[str] = mapped_column(String(64), nullable=False)
    display_name: Mapped[str] = mapped_column(String(200), nullable=False)
    mode: Mapped[str] = mapped_column(String(24), default="shadow", nullable=False)
    # Validated by Pydantic on every write; JSONB so a threshold change needs
    # no migration.
    definition: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    # An organisation policy an application cannot weaken.
    locked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    enforced_version: Mapped[int | None] = mapped_column(Integer)
    enforced_definition: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    requested_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    author_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    approved_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class PolicyRevision(Base):
    """Every version that was ever saved, who wrote it and who approved it."""

    __tablename__ = "policy_revisions"
    __table_args__ = (
        UniqueConstraint("policy_id", "version", name="uq_policy_revisions_version"),
        {"schema": "governance"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    policy_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("governance.policies.id", ondelete="CASCADE"), nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    mode: Mapped[str] = mapped_column(String(24), nullable=False)
    definition: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    note: Mapped[str] = mapped_column(Text, default="", nullable=False)
    author_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    approved_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    approval_note: Mapped[str] = mapped_column(Text, default="", nullable=False)
    # Approved by its own author while that author was the organisation's only
    # active Owner or Admin: four-eyes could not apply, and the record says so.
    single_approver: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = _created()


# What a customer may say about a call, and what a reviewer may conclude. Codes
# from fixed lists, never free text: a reason a customer typed would be message
# text at rest.
DISPUTE_REASONS = (
    "own_account_number",
    "did_not_mean_that",
    "real_question",
    "answer_wrong",
    "other",
)
DISPUTE_STATUSES = ("open", "upheld", "rejected")
# `suspension`: a suspend rule reached its count and a person decides.
REVIEW_SOURCES = ("flag", "dispute", "quality_report", "suspension")
REVIEW_STATUSES = ("open", "confirmed", "overturned", "dismissed")
CONFIRM_REASONS = ("correct", "not_enough_evidence")
# Why a proposed suspension was dismissed.
DISMISS_REASONS = (
    "ordinary_complaint",
    "blocks_were_mistakes",
    "already_resolved",
    "other",
)
OVERTURN_REASONS = (
    "false_positive_account_number",
    "false_positive_other",
    "detector_error",
    "rule_too_broad",
)
REVIEW_REASONS = CONFIRM_REASONS + OVERTURN_REASONS + DISMISS_REASONS


class Dispute(Base):
    """A customer saying a call's outcome was a mistake, from the company's app
    or filed for them by a support agent. Becomes a review item."""

    __tablename__ = "disputes"
    __table_args__ = (
        _app_fk("fk_disputes_application"),
        CheckConstraint(_in("reason", DISPUTE_REASONS), name="ck_disputes_reason"),
        CheckConstraint(_in("status", DISPUTE_STATUSES), name="ck_disputes_status"),
        CheckConstraint("filed_by IN ('customer','support')", name="ck_disputes_filed_by"),
        # One open dispute per call; a decided one can be followed by another.
        Index(
            "uq_disputes_open_call",
            "call_id",
            unique=True,
            postgresql_where=text("status = 'open'"),
        ),
        Index("ix_disputes_app_created", "application_id", text("created_at DESC")),
        {"schema": "governance"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    application_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    call_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    # The company's own customer id, as on the call.
    customer_id: Mapped[str] = mapped_column(String(200), nullable=False)
    reason: Mapped[str] = mapped_column(String(32), nullable=False)
    # On a test-key call: left out of the dispute rate.
    is_test: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # On a call the demo model answered, such as the simulator's: shown or left
    # out with the dashboard's Real/Demo switch.
    demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    filed_by: Mapped[str] = mapped_column(String(16), nullable=False)
    filed_by_member: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    status: Mapped[str] = mapped_column(String(16), default="open", nullable=False)
    created_at: Mapped[datetime] = _created()
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # For the `dispute.resolved` webhook: set once it is sent.
    resolution_notified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ReviewItem(Base):
    """One call for an analyst to confirm or overturn, with evidence but no text: from
    an enforcing rule's flag, a customer dispute, or a support quality report."""

    __tablename__ = "review_items"
    __table_args__ = (
        _app_fk("fk_review_items_application"),
        CheckConstraint(_in("source", REVIEW_SOURCES), name="ck_review_items_source"),
        CheckConstraint(_in("status", REVIEW_STATUSES), name="ck_review_items_status"),
        CheckConstraint(
            "reason IS NULL OR " + _in("reason", REVIEW_REASONS), name="ck_review_items_reason"
        ),
        # A call is in the queue once per source while it is open.
        Index(
            "uq_review_items_open_call_source",
            "call_id",
            "source",
            unique=True,
            postgresql_where=text("status = 'open'"),
        ),
        Index("ix_review_items_org_status", "organization_id", "status", text("created_at DESC")),
        # One open proposal per customer and policy: further blocks add to it.
        Index(
            "uq_review_items_open_proposal",
            "application_id",
            "customer_id",
            "policy_id",
            unique=True,
            postgresql_where=text("source = 'suspension' AND status = 'open'"),
        ),
        {"schema": "governance"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    application_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    call_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    source: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="open", nullable=False)
    dispute_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("governance.disputes.id", ondelete="SET NULL")
    )
    raised_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    customer_id: Mapped[str | None] = mapped_column(String(200))
    # As the call was decided: its outcome, the policy and revision behind it,
    # the rules that matched, and the detectors whose findings it carried.
    outcome_at_call: Mapped[str] = mapped_column(String(16), nullable=False)
    # On a test-key call: left out of the overturn rates.
    is_test: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # On a call the demo model answered.
    demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    policy_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    policy_version: Mapped[int | None] = mapped_column(Integer)
    rules: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list, nullable=False)
    detectors: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list, nullable=False)
    created_at: Mapped[datetime] = _created()
    reason: Mapped[str | None] = mapped_column(String(40))
    reviewer_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # A proposed suspension: the rule, its count and window, the hours it asks
    # for, and the blocks that reached the count (call ids only).
    proposal: Mapped[dict[str, Any] | None] = mapped_column(JSONB)


# ---------------------------------------------------------------------------
# ledger
# ---------------------------------------------------------------------------


class CallRecord(Base):
    """One LLM call, as metadata. Append only, hash chained, partitioned by month.

    `created_at` is part of the primary key because Postgres requires the
    partition key in every unique constraint on a partitioned table.
    """

    __tablename__ = "call_records"
    __table_args__ = (
        # One chain per organisation.
        UniqueConstraint("organization_id", "seq", "created_at", name="uq_call_records_org_seq"),
        # Newest first, because that is the only order a traffic list is read
        # in. DESC here must match the migration or it shows as phantom drift.
        Index("ix_call_records_app_created", "application_id", text("created_at DESC")),
        Index("ix_call_records_app_outcome", "application_id", "outcome", text("created_at DESC")),
        Index("ix_call_records_app_model", "application_id", "model", text("created_at DESC")),
        Index("ix_call_records_session", "application_id", "session_id"),
        # A customer's history condition and their timeline.
        Index(
            "ix_call_records_customer",
            "organization_id",
            "application_id",
            "customer_id",
            text("created_at DESC"),
        ),
        # Not unique: Postgres cannot enforce uniqueness on a partitioned table
        # without the partition key, and a retry arrives at a different time.
        Index(
            "ix_call_records_idempotency",
            "application_id",
            "idempotency_key",
            postgresql_where=text("idempotency_key IS NOT NULL"),
        ),
        CheckConstraint(
            "outcome IN ('allowed','flagged','redacted','blocked','refused')",
            name="ck_call_records_outcome",
        ),
        CheckConstraint(
            "status IN ('ok','error','blocked','refused')", name="ck_call_records_status"
        ),
        # No foreign keys: every partition would have to carry them, and
        # deleting an application must not destroy the record of what it did.
        {"schema": "ledger", "postgresql_partition_by": "RANGE (created_at)"},
    )

    call_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), primary_key=True, server_default=func.now(), nullable=False
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    application_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    api_key_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    # Made with a sentrara_test_ key. Kept out of the metrics.
    is_test: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    # Position in the organisation's chain.
    seq: Mapped[int] = mapped_column(BigInteger, nullable=False)

    route: Mapped[str] = mapped_column(String(64), default="chat.completions", nullable=False)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    model: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="ok", nullable=False)

    tokens_in: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    tokens_out: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # Part of tokens_out, as the provider reports it.
    tokens_reasoning: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # Eight decimals: a cheap call costs ~0.00003, and six would lose the third
    # significant figure on every row.
    cost_usd: Mapped[Decimal] = mapped_column(Numeric(14, 8), default=0, nullable=False)

    latency_ms: Mapped[Decimal] = mapped_column(Numeric(10, 2), default=0, nullable=False)
    ttft_ms: Mapped[Decimal | None] = mapped_column(Numeric(10, 2))
    overhead_ms: Mapped[Decimal] = mapped_column(Numeric(10, 2), default=0, nullable=False)

    # The only trace of the text. Proves a record was not altered without
    # revealing what was said.
    prompt_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    response_sha256: Mapped[str] = mapped_column(String(64), default="", nullable=False)

    risk_score: Mapped[Decimal] = mapped_column(Numeric(5, 4), default=0, nullable=False)
    outcome: Mapped[str] = mapped_column(String(16), default="allowed", nullable=False)
    signals: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)

    policy_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    policy_mode: Mapped[str | None] = mapped_column(String(16))
    # The revision of `policy_id` that decided the call.
    policy_version: Mapped[int | None] = mapped_column(Integer)
    # What enforcement would have done while the policy ran in shadow.
    shadow_outcome: Mapped[str | None] = mapped_column(String(16))

    # The company's own customer id and conversation id, as sent by its app.
    customer_id: Mapped[str | None] = mapped_column(String(200))
    session_id: Mapped[str | None] = mapped_column(String(128))
    idempotency_key: Mapped[str | None] = mapped_column(String(128))
    error_code: Mapped[str | None] = mapped_column(String(64))
    # The provider's finish reason: `length` is an answer cut off by the ceiling.
    finish_reason: Mapped[str | None] = mapped_column(String(32))

    # Outside the row hash, as is anything `_COVERED` in core.hashing does not
    # name, so adding a column later cannot change how existing rows hash.
    cache_hit: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # How many spans were replaced with placeholders, across both sides.
    redactions: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # The X-Sentrara-Consent: training header on this call.
    consent_training: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # Prompt tokens apportioned to system, history, latest message and
    # documents by character length, plus output and reasoning. An estimate.
    usage_by_reason: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    # Per-detector evidence nested by side: score, latency, version, degraded.
    detectors: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)

    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    row_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    hash_version: Mapped[int] = mapped_column(Integer, default=3, nullable=False)


class Checkpoint(Base):
    """A signature over an organisation's chain head, keyed outside the database, so a
    truncated and recomputed tail stops matching what was already signed."""

    __tablename__ = "checkpoints"
    __table_args__ = (
        Index("ix_checkpoints_org_at", "organization_id", text("at DESC")),
        {"schema": "ledger"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    at: Mapped[datetime] = _created()
    seq: Mapped[int] = mapped_column(BigInteger, nullable=False)
    head_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    record_count: Mapped[int] = mapped_column(Integer, nullable=False)
    signed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # "ed25519": verifiable by anyone with the public key.
    algorithm: Mapped[str] = mapped_column(String(16), default="ed25519", nullable=False)
    signature: Mapped[str | None] = mapped_column(String(128))


class ChainTrim(Base):
    """Where retention cut the front of an organisation's chain: the first seq
    left and the hash of the last row removed, so verification starts there."""

    __tablename__ = "chain_trims"
    __table_args__ = (
        Index("ix_chain_trims_org_seq", "organization_id", "before_seq"),
        {"schema": "ledger"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    trimmed_at: Mapped[datetime] = _created()
    before_seq: Mapped[int] = mapped_column(BigInteger, nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    records: Mapped[int] = mapped_column(Integer, nullable=False)


# ---------------------------------------------------------------------------
# telemetry
# ---------------------------------------------------------------------------


class DetectorRun(Base):
    """One detector's verdict on one side of one call. Derived and rebuildable."""

    __tablename__ = "detector_runs"
    __table_args__ = (
        Index("ix_detector_runs_app_at", "application_id", text("at DESC")),
        Index("ix_detector_runs_app_detector", "application_id", "detector", text("at DESC")),
        Index(
            "ix_detector_runs_degraded",
            "application_id",
            "detector",
            text("at DESC"),
            postgresql_where=text("degraded"),
        ),
        CheckConstraint("side IN ('prompt','response')", name="ck_detector_runs_side"),
        {"schema": "telemetry"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    application_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    call_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    at: Mapped[datetime] = _created()

    detector: Mapped[str] = mapped_column(String(64), nullable=False)
    version: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    tier: Mapped[int] = mapped_column(SmallInteger, default=0, nullable=False)
    side: Mapped[str] = mapped_column(String(16), nullable=False)

    latency_ms: Mapped[Decimal] = mapped_column(Numeric(10, 2), default=0, nullable=False)
    # Null means the detector did not run; zero means it ran and found nothing.
    score: Mapped[Decimal | None] = mapped_column(Numeric(5, 4))
    signals: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    degraded: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    reason: Mapped[str | None] = mapped_column(String(400))


class CustomerUsage(Base):
    """Tokens one customer used in one IST month, written by the worker.

    Rebuildable from the ledger. Test-key traffic is counted on its own row, so
    exercising an allowance with a test key never spends a real customer's.
    """

    __tablename__ = "customer_usage"
    __table_args__ = (
        ForeignKeyConstraint(
            ["end_user_id"],
            ["identity.end_users.id"],
            name="fk_customer_usage_end_user",
            ondelete="CASCADE",
        ),
        Index("ix_customer_usage_app_month", "application_id", "month"),
        {"schema": "telemetry"},
    )

    end_user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    month: Mapped[date] = mapped_column(Date, primary_key=True)
    is_test: Mapped[bool] = mapped_column(Boolean, primary_key=True)
    organization_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    application_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    tokens_in: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    tokens_out: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    tokens_reasoning: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    # Prompt tokens by reason, apportioned by character length: an estimate.
    tokens_system: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    tokens_history: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    tokens_latest: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    tokens_documents: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    calls: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    cost_usd: Mapped[Decimal] = mapped_column(Numeric(14, 8), default=0, nullable=False)
    updated_at: Mapped[datetime] = _created()


SAVINGS_MECHANISMS = (
    "cache",
    "history_trim",
    "duplicate_documents",
    "answer_ceiling",
    "reasoning_effort",
    "refusal",
)


class SavingsEvent(Base):
    """Tokens kept from the provider on one call. `basis` keeps measured, estimated and
    applied apart; they are never added together."""

    __tablename__ = "savings_events"
    __table_args__ = (
        Index("ix_savings_events_app_at", "application_id", text("at DESC")),
        Index("ix_savings_events_org_at", "organization_id", text("at DESC")),
        CheckConstraint(_in("mechanism", SAVINGS_MECHANISMS), name="ck_savings_events_mechanism"),
        CheckConstraint(
            "basis IN ('measured','estimated','applied')", name="ck_savings_events_basis"
        ),
        CheckConstraint("tokens >= 0", name="ck_savings_events_tokens"),
        {"schema": "telemetry"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    application_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    call_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    at: Mapped[datetime] = _created()
    is_test: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    mechanism: Mapped[str] = mapped_column(String(32), nullable=False)
    basis: Mapped[str] = mapped_column(String(16), nullable=False)
    tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    cost_usd: Mapped[Decimal] = mapped_column(Numeric(14, 8), default=0, nullable=False)


GROUNDING_STATUSES = ("checked", "skipped_too_long", "skipped_busy", "failed")


class GroundingCheck(Base):
    """Whether an answer was supported by the request's documents: score and counts
    only, written by the worker from the gateway's follow-up record."""

    __tablename__ = "grounding_checks"
    __table_args__ = (
        Index("ix_grounding_checks_app_at", "application_id", text("at DESC")),
        Index("ix_grounding_checks_org_at", "organization_id", text("at DESC")),
        CheckConstraint(_in("status", GROUNDING_STATUSES), name="ck_grounding_checks_status"),
        CheckConstraint(
            "score IS NULL OR (score >= 0 AND score <= 1)", name="ck_grounding_checks_score"
        ),
        {"schema": "telemetry"},
    )

    # One check per call.
    call_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    organization_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    application_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    at: Mapped[datetime] = _created()
    is_test: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    # The whole answer against the documents; null when it was not scored.
    score: Mapped[Decimal | None] = mapped_column(Numeric(5, 4))
    # Scored sentence by sentence only when the whole answer fell below the line.
    sentences_checked: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    unsupported_sentences: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    model_version: Mapped[str] = mapped_column(String(128), nullable=False)
    # What the groundedness rules decided. Flag at most: the answer had gone.
    outcome: Mapped[str] = mapped_column(String(16), default="allowed", nullable=False)
    shadow_outcome: Mapped[str | None] = mapped_column(String(16))
    policy_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))


# ---------------------------------------------------------------------------
# privacy
# ---------------------------------------------------------------------------


class DataKey(Base):
    """One consenting customer's random data key, stored only wrapped under
    TRAINING_KEY. Deleting the row makes their training text unreadable."""

    __tablename__ = "data_keys"
    __table_args__ = (_app_fk("fk_data_keys_application"), {"schema": "privacy"})

    end_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("identity.end_users.id", ondelete="CASCADE"), primary_key=True
    )
    organization_id: Mapped[uuid.UUID] = _org()
    application_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    # AES-256-GCM, associated data = organisation id + end user id.
    wrapped_key: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = _created()


class TrainingSample(Base):
    """The newest customer turn and its answer with every found personal value
    replaced by a fake, sealed with that customer's data key. Labels hold kinds
    and offsets, never text."""

    __tablename__ = "training_samples"
    __table_args__ = (
        _app_fk("fk_training_samples_application"),
        Index("ix_training_samples_org_created", "organization_id", "created_at"),
        Index("ix_training_samples_end_user", "end_user_id"),
        {"schema": "privacy"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    application_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    end_user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("identity.end_users.id", ondelete="CASCADE"), nullable=False
    )
    call_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    created_at: Mapped[datetime] = _created()
    ciphertext: Mapped[str] = mapped_column(Text, nullable=False)
    labels: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)


DATA_REQUEST_TYPES = ("access", "erasure", "withdraw_consent")
DATA_REQUEST_STATUSES = ("pending", "ready", "completed", "rejected", "expired")
DATA_REQUEST_OPENERS = ("application", "support", "privacy")
APPROVE_REASONS = ("identity_verified", "requested_through_app")
REJECT_REASONS = ("identity_not_verified", "duplicate_request", "legal_obligation", "other")


class DataRequest(Base):
    """A customer's request for their data, its erasure, or an end to training use.
    Staff see type, counts and dates; an access report is sealed and only the
    application can fetch it."""

    __tablename__ = "data_requests"
    __table_args__ = (
        _app_fk("fk_data_requests_application"),
        CheckConstraint(_in("type", DATA_REQUEST_TYPES), name="ck_data_requests_type"),
        CheckConstraint(_in("status", DATA_REQUEST_STATUSES), name="ck_data_requests_status"),
        CheckConstraint(_in("opened_by", DATA_REQUEST_OPENERS), name="ck_data_requests_opened_by"),
        CheckConstraint(
            "reason IS NULL OR " + _in("reason", APPROVE_REASONS + REJECT_REASONS),
            name="ck_data_requests_reason",
        ),
        Index("ix_data_requests_org_status", "organization_id", "status", text("created_at DESC")),
        Index("ix_data_requests_app_customer", "application_id", "customer_id"),
        {"schema": "privacy"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    application_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    end_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.end_users.id", ondelete="SET NULL")
    )
    # The company's customer id; replaced by the erasure token once erased.
    customer_id: Mapped[str] = mapped_column(String(200), nullable=False)
    type: Mapped[str] = mapped_column(String(24), nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="pending", nullable=False)
    opened_by: Mapped[str] = mapped_column(String(16), nullable=False)
    opened_by_member: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    # Calls, samples and disputes when opened: what the officer decides on.
    counts: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    created_at: Mapped[datetime] = _created()
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decided_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    reason: Mapped[str | None] = mapped_column(String(40))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # The sealed access report, until fetched or 7 days pass; then deleted.
    report_ciphertext: Mapped[str | None] = mapped_column(Text)
    report_key: Mapped[str | None] = mapped_column(String(16))
    report_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Erasure(Base):
    """One customer erased: when, what kinds of data, how many rows, who approved.
    Never the customer id or the token that replaced it."""

    __tablename__ = "erasures"
    __table_args__ = (
        Index("ix_erasures_org_at", "organization_id", text("erased_at DESC")),
        {"schema": "privacy"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    application_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    data_request_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("privacy.data_requests.id", ondelete="SET NULL")
    )
    erased_at: Mapped[datetime] = _created()
    approved_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    kinds: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list, nullable=False)
    counts: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    # Training bundles exported earlier that hold this customer's samples
    # (export id, hash, time): erasure cannot reach a file already exported.
    bundles: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)


class TrainingExport(Base):
    """One training bundle written by `python -m app.training export`. The vendor's
    record, across organisations, of which customers each bundle holds."""

    __tablename__ = "training_exports"
    __table_args__ = (
        UniqueConstraint("bundle_sha256", name="uq_training_exports_bundle"),
        {"schema": "privacy"},
    )

    id: Mapped[uuid.UUID] = _pk()
    exported_at: Mapped[datetime] = _created()
    bundle_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    since: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    samples: Mapped[int] = mapped_column(Integer, nullable=False)


class TrainingExportCustomer(Base):
    """A customer (internal id) whose samples are in a bundle; marked when erased,
    which is what lets `record-run` refuse that bundle."""

    __tablename__ = "training_export_customers"
    __table_args__ = (
        Index("ix_training_export_customers_end_user", "end_user_id"),
        {"schema": "privacy"},
    )

    export_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("privacy.training_exports.id", ondelete="CASCADE"), primary_key=True
    )
    end_user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    organization_id: Mapped[uuid.UUID] = _org()
    erased_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class TrainingRun(Base):
    """One run of the training notebook, recorded by Sentrara (the vendor):
    which bundle, how many samples, the metrics, and the model versions it made."""

    __tablename__ = "training_runs"
    __table_args__ = (
        UniqueConstraint("bundle_sha256", name="uq_training_runs_bundle"),
        {"schema": "privacy"},
    )

    id: Mapped[uuid.UUID] = _pk()
    recorded_at: Mapped[datetime] = _created()
    bundle_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    samples: Mapped[int] = mapped_column(Integer, nullable=False)
    counts: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    metrics: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    # Detector name -> the version the run produced; empty when nothing shipped.
    model_versions: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)


class TrainingRunOrganization(Base):
    """How many of one organisation's samples went into a run."""

    __tablename__ = "training_run_organizations"
    __table_args__ = ({"schema": "privacy"},)

    run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("privacy.training_runs.id", ondelete="CASCADE"), primary_key=True
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("identity.organizations.id", ondelete="CASCADE"), primary_key=True
    )
    samples: Mapped[int] = mapped_column(Integer, nullable=False)


# ---------------------------------------------------------------------------
# audit
# ---------------------------------------------------------------------------


class AuditEvent(Base):
    """Something a member did, with the values before and after. Chained per
    organisation by the worker, like the ledger; customer identifiers sit in
    `subjects`, outside the hash, so an erasure never breaks the chain."""

    __tablename__ = "events"
    __table_args__ = (
        Index("ix_audit_events_org_at", "organization_id", text("at DESC")),
        UniqueConstraint("organization_id", "seq", name="uq_audit_events_org_seq"),
        Index(
            "ix_audit_events_unchained",
            "organization_id",
            "ingest",
            postgresql_where=text("seq IS NULL"),
        ),
        {"schema": "audit"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    # Null for actions with no signed-in actor, such as a failed sign-in.
    member_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    target_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_id: Mapped[str | None] = mapped_column(String(64))
    before: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    after: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    ip: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    at: Mapped[datetime] = _created()
    # Insertion order, which the worker chains in.
    ingest: Mapped[int] = mapped_column(BigInteger, Identity(always=True), nullable=False)
    # Customer ids an event names, as {"subject:N": id}; `before` and `after`
    # carry the placeholders.
    subjects: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    seq: Mapped[int | None] = mapped_column(BigInteger)
    prev_hash: Mapped[str | None] = mapped_column(String(64))
    row_hash: Mapped[str | None] = mapped_column(String(64))
    hash_version: Mapped[int | None] = mapped_column(SmallInteger)


class AuditCheckpoint(Base):
    """An Ed25519 signature over an organisation's audit chain head, every 50 events."""

    __tablename__ = "checkpoints"
    __table_args__ = (
        UniqueConstraint("organization_id", "seq", name="uq_audit_checkpoints_org_seq"),
        {"schema": "audit"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    at: Mapped[datetime] = _created()
    seq: Mapped[int] = mapped_column(BigInteger, nullable=False)
    head_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    algorithm: Mapped[str] = mapped_column(String(16), default="ed25519", nullable=False)
    signature: Mapped[str | None] = mapped_column(String(128))


# ---------------------------------------------------------------------------
# operations: webhooks, alerts, incidents, exports
# ---------------------------------------------------------------------------

WEBHOOK_EVENTS = (
    "call.blocked",
    "customer.allowance_warning",
    "customer.suspension_proposed",
    "customer.suspended",
    "dispute.resolved",
    "data_request.completed",
    "incident.opened",
)
DELIVERY_STATES = ("pending", "delivered", "failed")


class WebhookEndpoint(Base, TimestampMixin):
    """Where an organisation wants its events: a URL, the events, a signing
    secret (sealed; shown once), optionally one application."""

    __tablename__ = "webhook_endpoints"
    __table_args__ = (
        ForeignKeyConstraint(
            ["application_id", "organization_id"],
            ["identity.applications.id", "identity.applications.organization_id"],
            name="fk_webhook_endpoints_application",
            ondelete="CASCADE",
        ),
        Index("ix_webhook_endpoints_org", "organization_id"),
        {"schema": "operations"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    application_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    description: Mapped[str] = mapped_column(String(200), default="", nullable=False)
    events: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list, nullable=False)
    secret_ciphertext: Mapped[str] = mapped_column(Text, nullable=False)
    secret_hint: Mapped[str] = mapped_column(String(24), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    disabled_reason: Mapped[str | None] = mapped_column(String(64))
    disabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # The first failed attempt since the last success.
    failing_since: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class WebhookEvent(Base):
    """One event as sent: ids, codes and names only. The customer id is a column
    too, so an erasure finds it."""

    __tablename__ = "webhook_events"
    __table_args__ = (
        Index("ix_webhook_events_org_at", "organization_id", text("created_at DESC")),
        Index("ix_webhook_events_customer", "organization_id", "customer_id"),
        {"schema": "operations"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    application_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    type: Mapped[str] = mapped_column(String(48), nullable=False)
    is_test: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    customer_id: Mapped[str | None] = mapped_column(String(200))
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = _created()


class WebhookDelivery(Base):
    """One event to one endpoint, retried with backoff for about a day."""

    __tablename__ = "webhook_deliveries"
    __table_args__ = (
        CheckConstraint(_in("state", DELIVERY_STATES), name="ck_webhook_deliveries_state"),
        Index(
            "ix_webhook_deliveries_due",
            "next_attempt_at",
            postgresql_where=text("state = 'pending'"),
        ),
        Index("ix_webhook_deliveries_endpoint", "endpoint_id", text("created_at DESC")),
        {"schema": "operations"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    event_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("operations.webhook_events.id", ondelete="CASCADE"), nullable=False
    )
    endpoint_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("operations.webhook_endpoints.id", ondelete="CASCADE"), nullable=False
    )
    state: Mapped[str] = mapped_column(String(16), default="pending", nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    next_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_status: Mapped[int | None] = mapped_column(Integer)
    last_error: Mapped[str | None] = mapped_column(String(32))
    created_at: Mapped[datetime] = _created()
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Set on a delivery started by "Resend": the same event id, a fresh series.
    resent_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )


class WebhookAttempt(Base):
    """One POST: status code, latency, attempt number. Never the response body."""

    __tablename__ = "webhook_attempts"
    __table_args__ = (
        Index("ix_webhook_attempts_delivery", "delivery_id", "attempt"),
        Index("ix_webhook_attempts_org_at", "organization_id", text("at DESC")),
        {"schema": "operations"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    delivery_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("operations.webhook_deliveries.id", ondelete="CASCADE"), nullable=False
    )
    attempt: Mapped[int] = mapped_column(Integer, nullable=False)
    at: Mapped[datetime] = _created()
    status_code: Mapped[int | None] = mapped_column(Integer)
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False)
    # A short code when nothing answered: timeout, refused_address, connect, tls.
    error: Mapped[str | None] = mapped_column(String(32))


ALERT_CHANNEL_KINDS = ("slack", "discord")
INCIDENT_STATUSES = ("open", "acknowledged", "resolved")
INCIDENT_KINDS = ("alert", "security", "system")


class AlertChannel(Base):
    """A Slack or Discord incoming webhook. Its URL is a credential: sealed, and
    shown afterwards only as a hint."""

    __tablename__ = "alert_channels"
    __table_args__ = (
        CheckConstraint(_in("kind", ALERT_CHANNEL_KINDS), name="ck_alert_channels_kind"),
        Index("ix_alert_channels_org", "organization_id"),
        {"schema": "operations"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    url_ciphertext: Mapped[str] = mapped_column(Text, nullable=False)
    url_hint: Mapped[str] = mapped_column(String(48), nullable=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = _created()


class AlertRule(Base, TimestampMixin):
    """A metric over a window compared with a threshold or a multiple of its own
    7-day average, for the organisation or one application."""

    __tablename__ = "alert_rules"
    __table_args__ = (
        ForeignKeyConstraint(
            ["application_id", "organization_id"],
            ["identity.applications.id", "identity.applications.organization_id"],
            name="fk_alert_rules_application",
            ondelete="CASCADE",
        ),
        CheckConstraint("comparison IN ('above','below')", name="ck_alert_rules_comparison"),
        CheckConstraint(
            "(threshold IS NULL) <> (baseline_multiple IS NULL)", name="ck_alert_rules_one_bar"
        ),
        CheckConstraint("window_minutes BETWEEN 1 AND 1440", name="ck_alert_rules_window"),
        Index(
            "uq_alert_rules_built_in",
            "organization_id",
            "built_in",
            unique=True,
            postgresql_where=text("built_in IS NOT NULL"),
        ),
        {"schema": "operations"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    application_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    metric: Mapped[str] = mapped_column(String(40), nullable=False)
    params: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    window_minutes: Mapped[int] = mapped_column(Integer, default=60, nullable=False)
    comparison: Mapped[str] = mapped_column(String(8), default="above", nullable=False)
    threshold: Mapped[Decimal | None] = mapped_column(Numeric(16, 6))
    baseline_multiple: Mapped[Decimal | None] = mapped_column(Numeric(8, 3))
    # A rate over fewer calls than this is noise, and does not fire.
    min_calls: Mapped[int] = mapped_column(Integer, default=20, nullable=False)
    channel_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(UUID(as_uuid=True)), default=list, nullable=False
    )
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    built_in: Mapped[str | None] = mapped_column(String(32))
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    last_evaluated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_value: Mapped[Decimal | None] = mapped_column(Numeric(20, 6))
    last_firing: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class Incident(Base):
    """An alert that fired (and kept firing), a security incident an Owner or
    Admin opened, or a system event such as a disabled webhook endpoint."""

    __tablename__ = "incidents"
    __table_args__ = (
        CheckConstraint(_in("status", INCIDENT_STATUSES), name="ck_incidents_status"),
        CheckConstraint(_in("kind", INCIDENT_KINDS), name="ck_incidents_kind"),
        # One unresolved incident per rule: firing again adds to it.
        Index(
            "uq_incidents_open_rule",
            "rule_id",
            unique=True,
            postgresql_where=text("status <> 'resolved' AND rule_id IS NOT NULL"),
        ),
        Index("ix_incidents_org_opened", "organization_id", text("opened_at DESC")),
        {"schema": "operations"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    application_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    rule_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("operations.alert_rules.id", ondelete="SET NULL")
    )
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), default="warning", nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="open", nullable=False)
    opened_at: Mapped[datetime] = _created()
    opened_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    last_fired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    fires: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    acknowledged_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    resolved_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    # Metric, value, threshold, window and scope; for a security incident, what
    # was affected as counts and categories. Never text.
    detail: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)


class IncidentEvent(Base):
    """A line on an incident's timeline."""

    __tablename__ = "incident_events"
    __table_args__ = (
        Index("ix_incident_events_incident", "incident_id", "at"),
        {"schema": "operations"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    incident_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("operations.incidents.id", ondelete="CASCADE"), nullable=False
    )
    at: Mapped[datetime] = _created()
    kind: Mapped[str] = mapped_column(String(24), nullable=False)
    member_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    detail: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)


EXPORT_KINDS = ("calls", "audit", "evidence")
EXPORT_STATUSES = ("queued", "ready", "downloaded", "expired", "failed")


class Export(Base):
    """A file of call records or audit events (metadata only) with its chain proof,
    or an evidence pack. Large ones are built by the worker and downloaded once."""

    __tablename__ = "exports"
    __table_args__ = (
        CheckConstraint(_in("kind", EXPORT_KINDS), name="ck_exports_kind"),
        CheckConstraint(_in("status", EXPORT_STATUSES), name="ck_exports_status"),
        Index("ix_exports_org_created", "organization_id", text("created_at DESC")),
        Index("ix_exports_queued", "created_at", postgresql_where=text("status = 'queued'")),
        {"schema": "operations"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    application_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    format: Mapped[str] = mapped_column(String(8), nullable=False)
    from_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    to_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="queued", nullable=False)
    requested_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("identity.members.id", ondelete="SET NULL")
    )
    # Whether the requester could read the audit log, which decides what an
    # evidence pack may carry.
    with_audit: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = _created()
    ready_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    downloaded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    rows: Mapped[int | None] = mapped_column(Integer)
    size: Mapped[int | None] = mapped_column(Integer)
    sha256: Mapped[str | None] = mapped_column(String(64))
    filename: Mapped[str | None] = mapped_column(String(120))
    # The file itself until it is downloaded; then null.
    archive: Mapped[bytes | None] = mapped_column(LargeBinary)
    # Chain head, start hash and checkpoint count: no rows, no text.
    proof: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    error: Mapped[str | None] = mapped_column(String(64))


class ChainCheck(Base):
    """The worker's periodic verification of a chain: when, whether it held, how
    far, and the last signed sequence. The dashboard and the status page read it.
    A ledger walk that held records where it ended (`through_seq`, and that row's
    hash), so a later check resumes there."""

    __tablename__ = "chain_checks"
    __table_args__ = (
        CheckConstraint("chain IN ('ledger','audit')", name="ck_chain_checks_chain"),
        Index("ix_chain_checks_org_chain_at", "organization_id", "chain", text("checked_at DESC")),
        {"schema": "operations"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    chain: Mapped[str] = mapped_column(String(8), nullable=False)
    checked_at: Mapped[datetime] = _created()
    valid: Mapped[bool] = mapped_column(Boolean, nullable=False)
    records: Mapped[int] = mapped_column(Integer, nullable=False)
    last_signed_seq: Mapped[int | None] = mapped_column(BigInteger)
    reason: Mapped[str | None] = mapped_column(String(200))
    through_seq: Mapped[int | None] = mapped_column(BigInteger)
    through_hash: Mapped[str | None] = mapped_column(String(64))


class RecordingRefusal(Base):
    """A call refused with 503 because the record stream could not take it. The
    ledger cannot hold it (recording is what was down), so it is counted here,
    in Postgres, for the built-in alert."""

    __tablename__ = "recording_refusals"
    __table_args__ = (
        Index("ix_recording_refusals_org_at", "organization_id", text("at DESC")),
        {"schema": "telemetry"},
    )

    id: Mapped[uuid.UUID] = _pk()
    organization_id: Mapped[uuid.UUID] = _org()
    application_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    call_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    is_test: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    at: Mapped[datetime] = _created()
