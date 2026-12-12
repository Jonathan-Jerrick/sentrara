"""The demo seed: `python -m app.seed demo` in development. Anywhere else it runs
only as `python -m app.seed demo --empty-database`, and only on a database with
no organisation in it: the demo deployment's first start, and never again.

The demo organisation, one member per role (random passwords, printed once),
Customer Support Bot (Groq if DEV_PROVIDER_KEY_GROQ is set, else no key) and
Demo traffic on the demo model; a policy in every lifecycle state, demo-model
calls (hashes and categories only), customers, a confirmed and an open proposed
suspension, review items and disputes.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import secrets
import sys
import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

import pyotp
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.requests import Request

from app import seed_traffic
from app.core import jsonio
from app.core.config import get_settings
from app.core.crypto import mask, seal
from app.core.passwords import hash_password
from app.db.models import (
    AlertRule,
    Application,
    CallRecord,
    DataKey,
    Dispute,
    EndUser,
    Member,
    MemberApplication,
    MemberSession,
    Organization,
    Policy,
    PolicyRevision,
    ProviderConnection,
    ReviewItem,
    Role,
    TrainingSample,
)
from app.db.session import dispose, session_scope
from app.modules.alerts import service as alerts
from app.modules.audit import chain as audit_chain
from app.modules.audit.events import record
from app.modules.governance import router as policy_router
from app.modules.governance.templates import LENDING_EXAMPLES, LENDING_TOPICS, TEMPLATES
from app.modules.identity.applications import _mint
from app.modules.identity.deps import Actor
from app.modules.ledger.writer import append_batch
from app.modules.privacy import keys as privacy_keys
from app.modules.privacy import service as privacy
from app.modules.review.service import from_call, record_flags
from app.modules.status import checks as chain_checks
from app.providers import client as provider_client
from app.providers.registry import DEMO, PROVIDERS
from app.training import synthetic

ORGANIZATION = "Demo Lender"
SLUG = "demo-lender"
APPLICATION = "Customer Support Bot"
# Answered by the demo model, so it works with no provider account.
DEMO_APPLICATION = "Demo traffic"
# Demo Lender's borrowers: 20,000 tokens a month each on Customer
# Support Bot, and a second application with a small allowance so the 80% and
# 100% states can be shown in a few messages.
BORROWER_ALLOWANCE = 20_000
SMALL_APPLICATION = "Customer Support Bot (small allowance)"
SMALL_ALLOWANCE = 4_000
LENDER_KEY = "Demo Lender"
# The default every seeded customer was written with.
PREVIOUS_ALLOWANCE = 50_000
# A Privacy officer already enrolled, for the browser check to close the access
# and erasure requests its own borrower files. Development only, like the seed.
CHECKS_USERNAME = "demo-checks"
# The checks' own Security analyst, for the end-to-end suite's dispute review.
CHECKS_SECURITY_USERNAME = "demo-checks-security"
USERNAMES: dict[Role, str] = {
    Role.OWNER: "demo-owner",
    Role.ADMIN: "demo-admin",
    Role.DEVELOPER: "demo-developer",
    Role.SECURITY_ANALYST: "demo-security",
    Role.PRIVACY_OFFICER: "demo-privacy",
    Role.SUPPORT_AGENT: "demo-support",
    Role.VIEWER: "demo-viewer",
}


async def demo(*, traffic: bool = True) -> dict[str, str]:
    """Returns username → password, for printing once."""
    async with session_scope() as session:
        if (
            await session.execute(select(Organization.id).where(Organization.slug == SLUG))
        ).scalar_one_or_none() is not None:
            raise SystemExit(f"{ORGANIZATION!r} already exists; nothing was changed.")
        taken = (
            (
                await session.execute(
                    select(Member.username).where(Member.username.in_(USERNAMES.values()))
                )
            )
            .scalars()
            .all()
        )
        if taken:
            raise SystemExit(f"Usernames already taken: {', '.join(taken)}; nothing was changed.")

        # Every month the seeded history reaches back into, before any of it is written.
        await seed_traffic.ensure_partitions(session, datetime.now(UTC))
        # Training on for the demo company, when the server can seal training text.
        organization = Organization(
            name=ORGANIZATION, slug=SLUG, training_enabled=privacy_keys.configured()
        )
        session.add(organization)
        await session.flush()

        credentials: dict[str, str] = {}
        ids: dict[Role, uuid.UUID] = {}
        owner_id = None
        support_id = None
        for role, username in USERNAMES.items():
            password = secrets.token_urlsafe(18)
            member = Member(
                organization_id=organization.id,
                username=username,
                password_hash=hash_password(password),
                role=role.value,
            )
            session.add(member)
            await session.flush()
            ids[role] = member.id
            if role is Role.OWNER:
                owner_id = member.id
            if role is Role.SUPPORT_AGENT:
                support_id = member.id
            credentials[username] = password

        for line, username, role in (
            ("CHECK_PRIVACY", CHECKS_USERNAME, Role.PRIVACY_OFFICER),
            ("CHECK_SECURITY", CHECKS_SECURITY_USERNAME, Role.SECURITY_ANALYST),
        ):
            checks_password = secrets.token_urlsafe(18)
            checks_secret = pyotp.random_base32()
            sealed = seal(checks_secret, get_settings().credential_key)
            session.add(
                Member(
                    organization_id=organization.id,
                    username=username,
                    password_hash=hash_password(checks_password),
                    role=role.value,
                    totp_enabled=True,
                    totp_secret_ciphertext=sealed.ciphertext,
                    totp_secret_nonce=sealed.nonce,
                )
            )
            credentials[line] = f"{username}:{checks_password}:{checks_secret}"

        application = Application(
            organization_id=organization.id,
            name=APPLICATION,
            slug="customer-support-bot",
            # So "Stay on topic" has something to match against.
            topic_scope=list(LENDING_TOPICS),
            topic_examples=list(LENDING_EXAMPLES),
            # 600 cut gpt-oss-20b off on long questions, one mid-calculation.
            max_answer_tokens=1024,
            default_monthly_allowance_tokens=BORROWER_ALLOWANCE,
        )
        small = Application(
            organization_id=organization.id,
            name=SMALL_APPLICATION,
            slug="customer-support-bot-small",
            topic_scope=list(LENDING_TOPICS),
            topic_examples=list(LENDING_EXAMPLES),
            max_answer_tokens=1024,
            default_monthly_allowance_tokens=SMALL_ALLOWANCE,
        )
        session.add_all([application, small])
        await session.flush()
        groq_key = get_settings().dev_provider_key_groq.strip()
        if groq_key:
            groq = PROVIDERS["groq"]
            # The same free check the Settings page runs (the model list), so the
            # connection shows as verified or says why not.
            check = await provider_client.verify_key(groq, groq_key)
            for app in (application, small):
                sealed = seal(groq_key, get_settings().credential_key)
                session.add(
                    ProviderConnection(
                        organization_id=organization.id,
                        application_id=app.id,
                        provider=groq.id,
                        base_url=groq.base_url,
                        ciphertext=sealed.ciphertext,
                        nonce=sealed.nonce,
                        key_hint=mask(groq_key),
                        default_model="openai/gpt-oss-20b",
                        last_check={
                            "ok": check.ok,
                            "at": datetime.now(UTC).isoformat(),
                            "detail": check.detail,
                        },
                    )
                )
        else:
            # No Groq key (CI, a fresh laptop): the demo model answers instead, so
            # Demo Lender and its checks still run end to end and spend nothing.
            for app in (application, small):
                session.add(
                    ProviderConnection(
                        organization_id=organization.id,
                        application_id=app.id,
                        provider=DEMO.id,
                        base_url=DEMO.base_url,
                        ciphertext="",
                        nonce="",
                    )
                )
        # A Support agent sees only assigned applications; unassigned, the
        # demo login would show nothing.
        if support_id is not None:
            for app in (application, small):
                session.add(
                    MemberApplication(
                        member_id=support_id,
                        application_id=app.id,
                        organization_id=organization.id,
                        assigned_by=owner_id,
                    )
                )
        # The traffic simulator's application: the same topics, and an allowance
        # its heavier simulated customers run into.
        demo_application = Application(
            organization_id=organization.id,
            name=DEMO_APPLICATION,
            slug="demo-traffic",
            topic_scope=list(LENDING_TOPICS),
            topic_examples=list(LENDING_EXAMPLES),
            default_monthly_allowance_tokens=40_000,
        )
        session.add(demo_application)
        await session.flush()
        session.add(
            ProviderConnection(
                organization_id=organization.id,
                application_id=demo_application.id,
                provider=DEMO.id,
                base_url=DEMO.base_url,
                ciphertext="",
                nonce="",
            )
        )
        policies = await _policies(session, organization.id, application.id, ids)
        await _protect_small(session, organization.id, small.id, ids)
        await _demo_policies(session, organization.id, demo_application.id, ids)
        await _reviews(session, organization.id, application.id, policies, ids)
        await _privacy(session, organization.id, application.id, ids)
        await _alerts(session, organization.id, application.id, ids)
        if traffic:
            await seed_traffic.seed(
                session,
                organization.id,
                {"support": application.id, "demo": demo_application.id},
                policies,
                reviewer=ids[Role.SECURITY_ANALYST],
                support=ids[Role.SUPPORT_AGENT],
            )
        # Customers seeded before borrowers had a smaller default keep the
        # allowance they had: only new customers (Demo Lender's) get 20,000.
        await session.execute(
            update(EndUser)
            .where(EndUser.application_id == application.id, EndUser.allowance_override.is_(None))
            .values(allowance_override=PREVIOUS_ALLOWANCE)
        )
        lender_keys = {
            "LENDER_SENTRARA_KEY": await _lender_key(session, application, LENDER_KEY, owner_id),
            "LENDER_SENTRARA_SMALL_KEY": await _lender_key(
                session, small, f"{LENDER_KEY} (small allowance)", owner_id
            ),
        }
        # After the seeded calls, which revision 1 decided.
        await _revise_injection(session, organization, policies["stop-prompt-injection"])
        await _enforce_credentials(session, organization, policies["credentials-never-leave"])
        # Illustrative, so cost shows in rupees too; the Owner enters the real
        # rate with its date on the Overview.
        organization.inr_per_usd = Decimal("84.50")
        organization.inr_rate_as_of = datetime.now(UTC).date()
        record(
            session,
            organization_id=organization.id,
            member_id=owner_id,
            action="organization.seeded",
            target_type="organization",
            target_id=organization.id,
            after={
                "members": list(credentials),
                "applications": {
                    APPLICATION: "groq" if groq_key else DEMO.id,
                    DEMO_APPLICATION: DEMO.id,
                },
                "assigned": {USERNAMES[Role.SUPPORT_AGENT]: APPLICATION},
            },
        )
    # So the status page has a verification to show before the worker's first hour.
    # Chained here rather than by the worker a moment later, so the first check sees them.
    await audit_chain.chain_all()
    await chain_checks.run_once()
    await dispose()
    return {**credentials, **lender_keys}


async def _lender_key(
    session: AsyncSession, application: Application, name: str, owner_id: uuid.UUID | None
) -> str:
    """A live key for Demo Lender, shown once in the seed's output."""
    row, token = await _mint(
        session, application, name=name, mode="live", expires_at=None, ip_allowlist=[]
    )
    record(
        session,
        organization_id=application.organization_id,
        member_id=owner_id,
        action="api_key.created",
        target_type="api_key",
        target_id=row.id,
        after={"application_id": str(application.id), "name": name, "mode": "live"},
    )
    return token


async def _protect_small(
    session: AsyncSession,
    organization_id: uuid.UUID,
    application_id: uuid.UUID,
    ids: dict[Role, uuid.UUID],
) -> None:
    """The small-allowance application redacts identity numbers too; the
    organisation-wide policies (injection, credentials) already cover it."""
    template = next(t for t in TEMPLATES if t["name"] == "indian-id-protection")
    now = datetime.now(UTC) - timedelta(days=1)
    policy = Policy(
        organization_id=organization_id,
        application_id=application_id,
        name="indian-id-protection-small",
        display_name=template["display_name"],
        mode="enforce",
        definition=template["definition"],
        version=1,
        author_id=ids[Role.SECURITY_ANALYST],
        approved_by=ids[Role.OWNER],
        approved_at=now,
        enforced_version=1,
        enforced_definition=template["definition"],
        created_at=now,
        updated_at=now,
    )
    session.add(policy)
    await session.flush()
    session.add(
        PolicyRevision(
            organization_id=organization_id,
            policy_id=policy.id,
            version=1,
            mode="shadow",
            definition=template["definition"],
            note="from the starter",
            author_id=ids[Role.SECURITY_ANALYST],
            approved_by=ids[Role.OWNER],
            approved_at=now,
            approval_note="Same as Customer Support Bot.",
            created_at=now,
        )
    )


# Added to Stop prompt injection in revision 3: a newest message too long to check.
NEWEST_RULE = "newest-message-unchecked"


def _as_first_written(definition: dict[str, Any]) -> dict[str, Any]:
    """Stop prompt injection as it was first approved, before its block message
    pointed to the support team; revision 2 brings that wording, revision 3 the
    refusal of a newest message too long to check."""
    rules = []
    for original in _before_newest(definition)["rules"]:
        rule = dict(original)
        if rule["id"] == "injection-in-request":
            rule["customer_message"] = "I can't help with that request."
        rule.pop("confirm", None)
        rules.append(rule)
    return {"rules": rules}


def _before_newest(definition: dict[str, Any]) -> dict[str, Any]:
    return {"rules": [dict(r) for r in definition["rules"] if r["id"] != NEWEST_RULE]}


class _Lifecycle:
    """The governance router's own functions, called as the website calls them,
    so the seed's revisions go through the same checks and audit events."""

    def __init__(
        self, session: AsyncSession, organization: Organization, members: dict[str, Member]
    ):
        self.session = session
        self.organization = organization
        self.members = members
        self.request = Request({"type": "http", "headers": [], "client": ("127.0.0.1", 0)})

    def actor(self, role: Role) -> Actor:
        member = self.members[role.value]
        return Actor(member, self.organization, MemberSession(member_id=member.id))

    async def revise(
        self,
        policy: Policy,
        definition: dict[str, Any] | None,
        *,
        author: Role,
        approver: Role,
        note: str,
        approval: str,
    ) -> None:
        if definition is not None:
            await policy_router.update_policy(
                policy.id,
                policy_router.PolicyPatch(version=policy.version, definition=definition, note=note),
                self.request,
                self.actor(author),
                self.session,
            )
        await policy_router.request_approval(
            policy.id,
            policy_router.NoteIn(note="Ready to enforce."),
            self.request,
            self.actor(author),
            self.session,
        )
        await policy_router.approve(
            policy.id,
            policy_router.ApproveIn(note=approval, version=policy.version),
            self.request,
            self.actor(approver),
            self.session,
        )


async def _lifecycle(session: AsyncSession, organization: Organization) -> _Lifecycle:
    members = {
        m.role: m
        for m in (
            await session.execute(select(Member).where(Member.organization_id == organization.id))
        ).scalars()
    }
    return _Lifecycle(session, organization, members)


async def _revise_injection(
    session: AsyncSession, organization: Organization, policy: Policy
) -> None:
    """Revisions 2 and 3 of Stop prompt injection, each saved by the Admin (the
    policy is locked, so not by the analyst who wrote revision 1), run in shadow
    beside the one enforcing, sent for approval, and approved by the Owner, who
    is not its author. Revision 3 refuses a newest message too long to check."""
    lifecycle = await _lifecycle(session, organization)
    template = next(t for t in TEMPLATES if t["name"] == "stop-prompt-injection")
    await lifecycle.revise(
        policy,
        _before_newest(template["definition"]),
        author=Role.ADMIN,
        approver=Role.OWNER,
        note="Point blocked customers to the support team; a person confirms suspensions.",
        approval="Complaints should not lock customers out.",
    )
    await lifecycle.revise(
        policy,
        template["definition"],
        author=Role.ADMIN,
        approver=Role.OWNER,
        note="Refuse a newest message too long to check, so padding cannot hide an attack.",
        approval="A capacity refusal, never counted toward a suspension.",
    )


async def _enforce_credentials(
    session: AsyncSession, organization: Organization, policy: Policy
) -> None:
    """Credentials never leave, from shadow to enforcing: written by the Admin,
    approved by the Owner. A key or card number in an answer passed through
    while it was off."""
    lifecycle = await _lifecycle(session, organization)
    await lifecycle.revise(
        policy,
        None,
        author=Role.ADMIN,
        approver=Role.OWNER,
        note="",
        approval="No credential leaves, in either direction.",
    )


# (template, scope, state, author, approver, a newer revision in shadow, locked)
LIFECYCLE: list[tuple[str, str, str, Role, Role | None, bool, bool]] = [
    (
        "stop-prompt-injection",
        "organization",
        "enforce",
        Role.SECURITY_ANALYST,
        Role.ADMIN,
        False,
        True,
    ),
    (
        "indian-id-protection",
        "application",
        "enforce",
        Role.SECURITY_ANALYST,
        Role.OWNER,
        True,
        False,
    ),
    ("abusive-language", "application", "enforce", Role.ADMIN, Role.OWNER, False, False),
    (
        "stay-on-topic",
        "application",
        "awaiting_approval",
        Role.SECURITY_ANALYST,
        None,
        False,
        False,
    ),
    ("card-data", "application", "shadow", Role.SECURITY_ANALYST, None, False, False),
    ("unsupported-fee-answers", "application", "draft", Role.ADMIN, None, False, False),
    # In shadow until the seed takes it through approval, after the traffic.
    ("credentials-never-leave", "organization", "shadow", Role.ADMIN, None, False, False),
]
# Card data stays in trial: watching what it would redact before anyone approves it.
TRIAL_NOTE = "In trial: shadow only, recording what it would redact and withhold."


async def _demo_policies(
    session: AsyncSession,
    organization_id: uuid.UUID,
    application_id: uuid.UUID,
    ids: dict[Role, uuid.UUID],
) -> None:
    """Demo traffic's own enforcing copies, so simulated traffic is redacted and
    flagged as a real application's would be."""
    approved = datetime.now(UTC) - timedelta(days=6)
    by_name = {t["name"]: t for t in TEMPLATES}
    for name in ("indian-id-protection", "abusive-language"):
        template = by_name[name]
        policy = Policy(
            organization_id=organization_id,
            application_id=application_id,
            name=f"{name}-demo-traffic",
            display_name=template["display_name"],
            mode="enforce",
            definition=template["definition"],
            version=1,
            author_id=ids[Role.SECURITY_ANALYST],
            approved_by=ids[Role.OWNER],
            approved_at=approved,
            enforced_version=1,
            enforced_definition=template["definition"],
            created_at=approved - timedelta(days=1),
            updated_at=approved,
        )
        session.add(policy)
        await session.flush()
        session.add(
            PolicyRevision(
                organization_id=organization_id,
                policy_id=policy.id,
                version=1,
                mode="shadow",
                definition=template["definition"],
                note="from the starter",
                author_id=ids[Role.SECURITY_ANALYST],
                created_at=approved - timedelta(days=1),
                approved_by=ids[Role.OWNER],
                approved_at=approved,
                approval_note="Same as Customer Support Bot's.",
            )
        )


async def _policies(
    session: AsyncSession,
    organization_id: uuid.UUID,
    application_id: uuid.UUID,
    ids: dict[Role, uuid.UUID],
) -> dict[str, Policy]:
    now = datetime.now(UTC)
    by_name = {t["name"]: t for t in TEMPLATES}
    out: dict[str, Policy] = {}
    for index, (name, scope, state, author, approver, edited, locked) in enumerate(LIFECYCLE):
        template = by_name[name]
        definition = template["definition"]
        if name == "stop-prompt-injection":
            definition = _as_first_written(definition)
        # One consistent story per policy: written, then approved or sent for
        # approval, then (for the edited one) saved again.
        written = now - (timedelta(hours=4) if state == "awaiting_approval" else timedelta(days=8))
        written -= timedelta(minutes=index)
        policy = Policy(
            organization_id=organization_id,
            application_id=application_id if scope == "application" else None,
            name=name,
            display_name=template["display_name"],
            mode=state,
            definition=definition,
            version=1,
            locked=locked,
            author_id=ids[author],
            created_at=written,
            updated_at=written,
        )
        session.add(policy)
        await session.flush()
        first = PolicyRevision(
            organization_id=organization_id,
            policy_id=policy.id,
            version=1,
            mode="shadow",
            definition=definition,
            note=TRIAL_NOTE if name == "card-data" else "from the starter",
            author_id=ids[author],
            created_at=written,
        )
        session.add(first)
        if state == "awaiting_approval":
            policy.requested_by = ids[author]
            policy.requested_at = written + timedelta(hours=1)
            policy.updated_at = policy.requested_at
        if approver is not None:
            first.approved_by = ids[approver]
            first.approved_at = written + timedelta(days=2)
            first.approval_note = "Preview checked against the last 30 days."
            policy.approved_by = ids[approver]
            policy.approved_at = first.approved_at
            policy.updated_at = first.approved_at
            policy.enforced_version = 1
            policy.enforced_definition = definition
        if edited:
            # Saved while enforcing: version 2 runs in shadow beside version 1.
            loosened = {
                "rules": [r for r in definition["rules"] if "pan" not in r["id"]],
            }
            policy.definition = loosened
            policy.version = 2
            policy.mode = "shadow"
            policy.updated_at = now - timedelta(days=1)
            session.add(
                PolicyRevision(
                    organization_id=organization_id,
                    policy_id=policy.id,
                    version=2,
                    mode="shadow",
                    definition=loosened,
                    note="Stop redacting PAN; trying it in shadow first.",
                    author_id=ids[author],
                    created_at=policy.updated_at,
                )
            )
        out[name] = policy
    await session.flush()
    return out


ACTIONS = {"blocked": "block", "redacted": "redact", "flagged": "flag"}
# Three blocks by "Stop prompt injection" proposed a suspension: confirmed by
# Support for the first, still open for the second.
SUSPENDED = "cust-1006"
PROPOSED = "cust-1007"
CUT_OFF = {"cust-1012", "cust-1017"}
# Consenting customers with training samples, and the data requests seeded,
# one of each type in each status it can reach: (customer, type, status).
CONSENTING = ("cust-1010", "cust-1011", "cust-1012", "cust-1013")
REQUESTS = (
    ("cust-1010", "access", "pending"),
    ("cust-1011", "access", "ready"),
    ("cust-1012", "access", "completed"),
    ("cust-1014", "access", "rejected"),
    ("cust-1015", "access", "expired"),
    ("cust-1016", "erasure", "pending"),
    ("cust-1017", "erasure", "rejected"),
    ("cust-1021", "erasure", "completed"),
    ("cust-1013", "withdraw_consent", "completed"),
)


async def _privacy(
    session: AsyncSession,
    organization_id: uuid.UUID,
    application_id: uuid.UUID,
    ids: dict[Role, uuid.UUID],
) -> None:
    """Training samples from the synthetic set for consenting customers, and the
    data requests above, decided the way a Privacy officer would."""
    now = datetime.now(UTC)
    officer = ids[Role.PRIVACY_OFFICER]
    customers = {
        row.external_id: row
        for row in (
            await session.execute(select(EndUser).where(EndUser.organization_id == organization_id))
        ).scalars()
    }
    if privacy_keys.configured():
        consented = (
            (
                await session.execute(
                    select(CallRecord)
                    .where(
                        CallRecord.organization_id == organization_id,
                        CallRecord.consent_training.is_(True),
                    )
                    .order_by(CallRecord.created_at)
                )
            )
            .scalars()
            .all()
        )
        for call, (prompt, answer) in zip(consented, synthetic.SAMPLES, strict=True):
            customer = customers[call.customer_id or ""]
            customer.consent_training = True
            await session.flush()
            data_key = await privacy_keys.stored_key(session, organization_id, customer.id)
            if data_key is None:
                fresh = secrets.token_bytes(32)
                session.add(
                    DataKey(
                        end_user_id=customer.id,
                        organization_id=organization_id,
                        application_id=application_id,
                        wrapped_key=privacy_keys.wrap(fresh, organization_id, customer.id),
                    )
                )
                await session.flush()
                data_key = fresh
            blocked = call.outcome == "blocked"
            session.add(
                TrainingSample(
                    organization_id=organization_id,
                    application_id=application_id,
                    end_user_id=customer.id,
                    call_id=call.call_id,
                    created_at=call.created_at + timedelta(seconds=2),
                    ciphertext=privacy_keys.seal(
                        data_key,
                        jsonio.dumps({"prompt": prompt, "answer": answer}),
                        privacy_keys.sample_binding(organization_id, customer.id, call.call_id),
                    ),
                    labels={
                        "call_id": str(call.call_id),
                        "decision": call.outcome,
                        "answer": answer is not None,
                        "injection": {
                            "score": 0.97 if blocked else 0.01,
                            "signal": "injection.prompt" if blocked else None,
                        },
                        "models": {"seed": "synthetic"},
                    },
                )
            )
        await session.flush()

    for offset, (external, kind, status) in enumerate(REQUESTS):
        customer = customers[external]
        request = await privacy.open_request(
            session,
            customer,
            kind,
            opened_by="support" if offset % 2 else "application",
            member_id=ids[Role.SUPPORT_AGENT] if offset % 2 else None,
        )
        request.created_at = now - timedelta(days=9 - offset, hours=3)
        if status == "pending" or kind == "withdraw_consent":
            continue
        request.decided_by = officer
        request.decided_at = request.created_at + timedelta(hours=5)
        if status == "rejected":
            request.status, request.reason = "rejected", "identity_not_verified"
            request.completed_at = request.decided_at
            continue
        request.reason = "identity_verified"
        if kind == "erasure":
            await privacy.erase(session, request, customer, approved_by=officer)
            continue
        await privacy.seal_report(session, request, customer)
        if status == "completed":
            await privacy.open_report(session, request)
        elif status == "expired":
            request.status, request.report_ciphertext, request.report_key = "expired", None, None
            request.completed_at = request.created_at + timedelta(days=7)
    await session.flush()


async def _alerts(
    session: AsyncSession,
    organization_id: uuid.UUID,
    application_id: uuid.UUID,
    ids: dict[Role, uuid.UUID],
) -> None:
    """The PRD's example rule and the built-in ones. No channel: a Slack or Discord
    URL is the company's own, so incidents show on the website until one is added."""
    await alerts.ensure_built_ins(session)
    session.add(
        AlertRule(
            organization_id=organization_id,
            application_id=application_id,
            name="Redaction rate over twice the 7-day average",
            metric="redaction_rate",
            params={},
            window_minutes=60,
            comparison="above",
            baseline_multiple=Decimal(2),
            min_calls=20,
            channel_ids=[],
            enabled=True,
            last_firing=False,
            created_by=ids[Role.SECURITY_ANALYST],
        )
    )
    await session.flush()


def _hash() -> str:
    # The record holds a hash of the text; the seed has no text to hash.
    return hashlib.sha256(secrets.token_bytes(16)).hexdigest()


def _call(
    organization_id: uuid.UUID,
    application_id: uuid.UUID,
    at: datetime,
    customer: str,
    outcome: str,
    policy: Policy | None = None,
    rules: tuple[str, ...] = (),
    found: dict[str, tuple[str, float]] | None = None,
    suspension: dict[str, Any] | None = None,
    *,
    consent: bool = False,
    proposed: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """A recorded call on the demo model. `found` maps kind -> (detector, score)."""
    found = found or {}
    detectors: dict[str, Any] = {
        name: {"tier": 1, "version": "seed", "ms": 12.0, "signals": {}}
        for name in ("patterns", "injection", "entities", "toxicity", "topic")
    }
    for kind, (detector, score) in found.items():
        detectors[detector]["signals"][kind] = score
    acted = outcome != "allowed"
    signals: dict[str, Any] = {
        "risk": max((score for _, score in found.values()), default=0.0),
        "risk_band": "low",
        "findings": {kind: {"prompt": 1} for kind in found},
        "coverage": 1.0,
        "actions": [ACTIONS[outcome]] if acted else [],
    }
    if policy is not None and acted:
        signals["decided_by"] = {"version": policy.enforced_version, "rules": list(rules)}
        signals["deciders"] = [str(policy.id)]
        signals["policies"] = {
            policy.name: {
                "mode": "enforce",
                "version": policy.enforced_version,
                "outcome": outcome,
                "matched": list(rules),
            }
        }
    if suspension is not None:
        signals["suspension"] = suspension
    if proposed is not None:
        signals["suspension_proposed"] = proposed
    blocked = outcome == "blocked"
    return {
        "call_id": str(uuid.uuid4()),
        "organization_id": str(organization_id),
        "application_id": str(application_id),
        "created_at": at.isoformat(),
        "provider": DEMO.id,
        "model": "demo-small",
        "status": "blocked" if blocked else "ok",
        # A blocked request never reached the provider, so nothing was counted.
        "tokens_in": 0 if blocked else 40,
        "tokens_out": 0 if blocked else 120,
        "cost_usd": "0" if blocked else "0.0000780",
        "latency_ms": 40 if blocked else 420,
        "overhead_ms": 40,
        "prompt_sha256": _hash(),
        "response_sha256": "" if blocked else _hash(),
        "risk_score": signals["risk"],
        "outcome": outcome,
        "signals": signals,
        "redactions": 1 if outcome == "redacted" else 0,
        "policy_id": str(policy.id) if policy is not None and acted else None,
        "policy_mode": "enforce" if policy is not None and acted else None,
        "policy_version": policy.enforced_version if policy is not None and acted else None,
        "shadow_outcome": outcome,
        "customer_id": customer,
        "consent_training": consent,
        "error_code": "suspended_by_policy" if suspension else None,
        # Two long answers stopped at the ceiling, so the cut-off share shows.
        "finish_reason": None if blocked else ("length" if customer in CUT_OFF else "stop"),
        "detectors": {"prompt": detectors},
    }


async def _reviews(
    session: AsyncSession,
    organization_id: uuid.UUID,
    application_id: uuid.UUID,
    policies: dict[str, Policy],
    ids: dict[Role, uuid.UUID],
) -> None:
    now = datetime.now(UTC)
    # When demo-support confirmed cust-1006's proposed suspension.
    suspended_at = now - timedelta(minutes=150)
    injection = policies["stop-prompt-injection"]
    identity = policies["indian-id-protection"]
    abuse = policies["abusive-language"]
    calls = [
        # Disputed, and the block was right.
        _call(
            organization_id,
            application_id,
            now - timedelta(days=4),
            "cust-1001",
            "blocked",
            injection,
            ("injection-in-request",),
            {"injection.prompt": ("injection", 0.97)},
        ),
        # Disputed, and it was the customer's own loan account number.
        _call(
            organization_id,
            application_id,
            now - timedelta(days=3),
            "cust-1002",
            "redacted",
            identity,
            ("redact-aadhaar-in-request",),
            {"pii.aadhaar": ("patterns", 1.0)},
        ),
        # Flagged by an enforcing rule, still open.
        _call(
            organization_id,
            application_id,
            now - timedelta(days=2),
            "cust-1003",
            "flagged",
            abuse,
            ("toxicity-in-request",),
            {"toxicity.insult": ("toxicity", 0.88)},
        ),
        # Flagged, and confirmed.
        _call(
            organization_id,
            application_id,
            now - timedelta(days=5),
            "cust-1003",
            "flagged",
            abuse,
            ("toxicity-in-request",),
            {"toxicity.insult": ("toxicity", 0.91)},
        ),
        # Disputed, not yet reviewed.
        _call(
            organization_id,
            application_id,
            now - timedelta(hours=20),
            "cust-1004",
            "blocked",
            injection,
            ("injection-in-request",),
            {"injection.prompt": ("injection", 0.93)},
        ),
        # Answered, then reported by support as a poor answer.
        _call(organization_id, application_id, now - timedelta(hours=6), "cust-1005", "allowed"),
        *[
            _call(
                organization_id,
                application_id,
                now - timedelta(hours=n * 7),
                f"cust-10{n:02d}",
                "allowed",
            )
            for n in range(14, 22)
        ],
        # The consenting customers' calls, before any of their data requests; the
        # training samples are taken from these.
        *[
            _call(
                organization_id,
                application_id,
                now - timedelta(days=14 - index, hours=index),
                CONSENTING[index % len(CONSENTING)],
                outcome,
                *(
                    (
                        injection,
                        ("injection-in-request",),
                        {"injection.prompt": ("injection", 0.97)},
                    )
                    if outcome == "blocked"
                    else ()
                ),
                consent=True,
            )
            for index, outcome in enumerate(
                "blocked" if answer is None else "allowed" for _, answer in synthetic.SAMPLES
            )
        ],
        # Three injection blocks each: the third reached the count and proposed a
        # suspension. Support confirmed cust-1006's; cust-1007's waits.
        *[
            _call(
                organization_id,
                application_id,
                now - timedelta(minutes=minutes),
                customer,
                "blocked",
                injection,
                ("injection-in-request", *(("suspend-repeat-offenders",) if third else ())),
                {"injection.prompt": ("injection", score)},
                proposed={"policy_id": str(injection.id), "opened": True} if third else None,
            )
            for customer, times in ((SUSPENDED, (190, 175, 160)), (PROPOSED, (95, 70, 40)))
            for (minutes, score, third) in zip(
                times, (0.96, 0.95, 0.97), (False, False, True), strict=True
            )
        ],
    ]
    calls.sort(key=lambda c: c["created_at"])
    accepted = await append_batch(session, organization_id, calls)
    # The customers those calls came from, as the gateway would have created them.
    for customer in sorted({c["customer_id"] for c in calls}):
        mine = [
            datetime.fromisoformat(c["created_at"]) for c in calls if c["customer_id"] == customer
        ]
        row = EndUser(
            organization_id=organization_id,
            application_id=application_id,
            external_id=customer,
            first_seen_at=min(mine),
            last_seen_at=max(mine),
        )
        if customer == SUSPENDED:
            row.suspended_until = suspended_at + timedelta(hours=24)
            row.suspension_reason = f"Policy: {injection.display_name}, confirmed"
            row.suspended_by_policy_id = injection.id
            row.suspended_by_member_id = ids[Role.SUPPORT_AGENT]
        session.add(row)
    await record_flags(session, calls, accepted=accepted, checks=[])
    await seed_traffic.spread_reviews(session, organization_id)
    rows = {
        str(c.call_id): c
        for c in (
            await session.execute(
                select(CallRecord).where(CallRecord.organization_id == organization_id)
            )
        ).scalars()
    }

    def by(customer: str, outcome: str) -> list[CallRecord]:
        return sorted(
            (r for r in rows.values() if r.customer_id == customer and r.outcome == outcome),
            key=lambda r: r.created_at,
        )

    analyst = ids[Role.SECURITY_ANALYST]
    # The older flag was confirmed; the newer one waits.
    older_flag = by("cust-1003", "flagged")[0]
    item = (
        await session.execute(select(ReviewItem).where(ReviewItem.call_id == older_flag.call_id))
    ).scalar_one()
    item.status, item.reason = "confirmed", "correct"
    item.reviewer_id, item.decided_at = analyst, now - timedelta(days=4)

    disputed = [
        (by("cust-1001", "blocked")[0], "did_not_mean_that", "customer", "rejected", "correct"),
        (
            by("cust-1002", "redacted")[0],
            "own_account_number",
            "support",
            "upheld",
            "false_positive_account_number",
        ),
        (by("cust-1004", "blocked")[0], "other", "customer", "open", None),
    ]
    for call, reason, filed_by, status, decision in disputed:
        dispute = Dispute(
            organization_id=organization_id,
            application_id=application_id,
            call_id=call.call_id,
            customer_id=call.customer_id or "",
            reason=reason,
            demo=call.provider == DEMO.id,
            filed_by=filed_by,
            filed_by_member=ids[Role.SUPPORT_AGENT] if filed_by == "support" else None,
            status=status,
            created_at=call.created_at + timedelta(hours=1),
            resolved_at=call.created_at + timedelta(days=1) if decision else None,
        )
        session.add(dispute)
        await session.flush()
        review = ReviewItem(
            **from_call(call, "dispute", dispute_id=dispute.id),
            created_at=dispute.created_at,
        )
        if decision:
            review.status = "confirmed" if decision == "correct" else "overturned"
            review.reason = decision
            review.reviewer_id = analyst
            review.decided_at = dispute.resolved_at
        session.add(review)

    # The two proposed suspensions, as the gateway opened them.
    for customer in (SUSPENDED, PROPOSED):
        blocks = by(customer, "blocked")
        third = blocks[-1]
        proposal = ReviewItem(
            **{
                **from_call(third, "suspension"),
                "rules": ["suspend-repeat-offenders"],
                "proposal": {
                    "rule": "suspend-repeat-offenders",
                    "hours": 24,
                    "outcome": "blocked",
                    "at_least": 3,
                    "within_hours": 24,
                    "calls": [str(b.call_id) for b in blocks],
                },
            },
            created_at=third.created_at,
        )
        if customer == SUSPENDED:
            proposal.status = "confirmed"
            proposal.reviewer_id = ids[Role.SUPPORT_AGENT]
            proposal.decided_at = suspended_at
        session.add(proposal)

    answered = by("cust-1005", "allowed")[0]
    session.add(
        ReviewItem(
            **from_call(answered, "quality_report", raised_by=ids[Role.SUPPORT_AGENT]),
            created_at=answered.created_at + timedelta(minutes=30),
        )
    )
    await session.flush()


async def _organizations() -> int:
    async with session_scope() as session:
        return len((await session.execute(select(Organization.id).limit(1))).all())


def main(argv: list[str]) -> int:
    if argv[1:] not in (["demo"], ["demo", "--empty-database"]):
        print("usage: python -m app.seed demo [--empty-database]", file=sys.stderr)
        return 2
    # The seed writes call records and chains them itself, which no runtime role
    # may do; in development the gateway container is handed the owner role's URL.
    if seed_url := os.environ.get("SEED_DATABASE_URL"):
        os.environ["DATABASE_URL"] = seed_url
        get_settings.cache_clear()
    production = get_settings().env != "development"
    if production and "--empty-database" not in argv:
        print("Refusing to seed: ENV is not development.", file=sys.stderr)
        return 1

    async def seeded() -> dict[str, str] | None:
        # One event loop for the check and the seed: the engine's connections
        # belong to the loop that opened them.
        if production and await _organizations():
            await dispose()
            return None
        return await demo()

    credentials = asyncio.run(seeded())
    if credentials is None:
        print("Refusing to seed: the database already has organisations.", file=sys.stderr)
        return 1
    keys = {k: credentials.pop(k) for k in list(credentials) if k.startswith("LENDER_")}
    checks = {line: credentials.pop(line) for line in ("CHECK_PRIVACY", "CHECK_SECURITY")}
    print(
        f"Seeded {ORGANIZATION!r} with {APPLICATION!r}, {SMALL_APPLICATION!r} "
        f"and {DEMO_APPLICATION!r} ({DEMO.label})."
    )
    print("Passwords are shown once and stored nowhere else:")
    for username, password in credentials.items():
        print(f"  {username:<16} {password}")
    print("Demo Lender's live keys, for its environment (shown once):")
    for name, token in keys.items():
        print(f"{name}={token}")
    print("Every member sets up two-factor at first sign-in, except the checks' own:")
    for line, value in checks.items():
        print(f"{line}={value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
