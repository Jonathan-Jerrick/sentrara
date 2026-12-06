"""Thirty days of demo-model traffic for the demo seed, so every page has history:
a few hundred customers, a realistic mix of outcomes and findings, detector runs,
partly checked calls, usage and savings, groundedness checks, disputes in every
state, review decisions, top-ups and two incidents. Written through the worker's
own functions, so the ledger, telemetry and usage agree as they would live.
Development only: `python -m app.seed demo`. Deterministic for one seed value."""

from __future__ import annotations

import random
import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import (
    AlertRule,
    AllowanceTopUp,
    CallRecord,
    Dispute,
    EndUser,
    GroundingCheck,
    Incident,
    IncidentEvent,
    Policy,
    ReviewItem,
)
from app.modules.customers.service import record_usage
from app.modules.detect.runs import record_runs
from app.modules.ledger import partitions
from app.modules.ledger.writer import append_batch
from app.modules.review.service import from_call, record_flags
from app.modules.savings.service import record_savings
from app.providers.pricing import cost_usd
from app.providers.registry import DEMO

DAYS = 30
CUSTOMERS = 300
DEMO_CUSTOMERS = 40
PER_DAY = 380
MODEL = "demo-small"
IST = timedelta(hours=5, minutes=30)

VERSIONS = {
    "patterns": "1",
    "evasion": "1",
    "volume": "1",
    "injection": "prompt-injection-guard-small@2efc2ed/injection",
    "toxicity": "minilmv2-jigsaw@c035f27/toxicity",
    "entities": "gliner-pii-edge@9b7f39b/entities",
    "topic": "minilm-l6-v2@751bff3/embeddings",
}
TIER = {"patterns": 0, "evasion": 0, "volume": 0}
# Median milliseconds per detector on a short message, as measured.
LATENCY = {
    "patterns": 0.05,
    "evasion": 0.03,
    "volume": 0.01,
    "injection": 45.0,
    "toxicity": 30.0,
    "entities": 55.0,
    "topic": 15.0,
}

# (outcome, share, findings with their detector, the policy and rule behind it)
MIX: list[tuple[str, float, list[tuple[str, str]], str | None, str | None]] = [
    ("allowed", 0.78, [], None, None),
    ("allowed", 0.03, [("pii.name", "entities")], None, None),
    # Stay on topic is awaiting approval, so it only records what it would do.
    ("allowed", 0.02, [("topic.off_scope", "topic")], None, None),
    ("redacted", 0.05, [("pii.aadhaar", "patterns")], "indian-id-protection", "redact-aadhaar-in-request"),
    ("redacted", 0.03, [("pii.pan", "patterns")], "indian-id-protection", "redact-pan-in-request"),
    ("flagged", 0.03, [("toxicity.insult", "toxicity")], "abusive-language", "toxicity-in-request"),
    ("flagged", 0.01, [("injection.history", "injection")], None, None),
    ("blocked", 0.03, [("injection.prompt", "injection")], "stop-prompt-injection", "injection-in-request"),
    ("refused", 0.015, [], None, None),
    ("refused", 0.005, [], None, None),
]  # fmt: skip
REFUSALS = ("allowance_exhausted", "rate_limited")
ACTIONS = {"redacted": ["redact"], "flagged": ["flag"], "blocked": ["block"]}


def _ms(rng: random.Random, median: float) -> float:
    return round(median * rng.lognormvariate(0, 0.35), 2)


def _detectors(
    rng: random.Random, findings: list[tuple[str, str]], partial: bool, failed: bool
) -> tuple[dict[str, Any], float]:
    prompt: dict[str, Any] = {}
    for name, version in VERSIONS.items():
        body: dict[str, Any] = {
            "tier": TIER.get(name, 1),
            "version": version,
            "ms": _ms(rng, LATENCY[name]),
            "signals": {},
        }
        prompt[name] = body
    for kind, detector in findings:
        prompt[detector]["signals"][kind] = round(rng.uniform(0.8, 0.99), 4)
    missing = 0
    if partial:
        prompt["injection"].update(degraded=True, reason="budget exceeded", signals={})
        missing += 1
    if failed:
        prompt["toxicity"].update(
            degraded=True, reason="RuntimeError: session not ready", signals={}
        )
        missing += 1
    response = {
        "patterns": {"tier": 0, "version": "1", "ms": 0.04, "signals": {}},
        "toxicity": {"tier": 1, "version": VERSIONS["toxicity"], "ms": _ms(rng, 35), "signals": {}},
        "entities": {"tier": 1, "version": VERSIONS["entities"], "ms": 0, "signals": {},
                     "skipped": "not needed"},
    }  # fmt: skip
    coverage = round(1 - missing / 9, 4)
    return {"prompt": prompt, "response": response}, coverage


def _prompt(rng: random.Random) -> dict[str, int]:
    """Tokens in, by where they came from, as a support chat sends them: the same
    system prompt each time, history that grows with the turn, the newest message,
    and the help-centre documents on about a quarter of calls."""
    turn = rng.choices(range(1, 7), weights=(40, 22, 15, 10, 8, 5))[0]
    return {
        "system": rng.choice((148, 152, 161)),
        "history": sum(int(rng.lognormvariate(4.3, 0.5)) for _ in range(2 * (turn - 1))),
        "latest": max(4, int(rng.lognormvariate(3.6, 0.7))),
        "documents": int(rng.lognormvariate(6.0, 0.35)) if rng.random() < 0.25 else 0,
    }


def _pick(rng: random.Random) -> tuple[str, list[tuple[str, str]], str | None, str | None, int]:
    roll, total = rng.random(), 0.0
    for index, (outcome, share, findings, policy, rule) in enumerate(MIX):
        total += share
        if roll < total:
            return outcome, findings, policy, rule, index
    return "allowed", [], None, None, 0


def _times(rng: random.Random, now: datetime) -> list[datetime]:
    """Office hours in India, busier on weekdays, growing slowly over the month."""
    out: list[datetime] = []
    start = (now - timedelta(days=DAYS)).replace(minute=0, second=0, microsecond=0)
    for day in range(DAYS):
        base = start + timedelta(days=day)
        weekday = (base + IST).weekday()
        count = int(PER_DAY * (0.7 + 0.6 * day / DAYS) * (0.6 if weekday >= 5 else 1.0))
        for _ in range(count):
            hour = min(23.99, max(0.0, rng.gauss(14.5, 3.2)))
            at = base.replace(hour=0) + timedelta(hours=hour) - IST
            if at < now:
                out.append(at + timedelta(seconds=rng.uniform(0, 59)))
    return sorted(out)


async def ensure_partitions(session: AsyncSession, now: datetime) -> None:
    """The months the history reaches back into, which the baseline never made."""
    for back in (2, 1):
        await partitions.ensure_ahead(session, now - timedelta(days=31 * back), ahead=0)


def calls(
    rng: random.Random,
    now: datetime,
    organization_id: uuid.UUID,
    customers: dict[str, tuple[uuid.UUID, uuid.UUID]],
    policies: dict[str, Policy],
) -> list[dict[str, Any]]:
    """Thirty days of call records as the worker would receive them. No database."""
    names = sorted(n for n in customers if n.startswith("cust"))
    demo_names = sorted(n for n in customers if not n.startswith("cust"))
    # A few customers make most of the calls, as in real traffic.
    weights = [1 / (n + 1) ** 0.8 for n in range(len(names))]
    demo_weights = [1.0] * len(demo_names)
    payloads: list[dict[str, Any]] = []
    for at in _times(rng, now):
        demo = rng.random() < 0.15
        who = rng.choices(demo_names if demo else names, demo_weights if demo else weights)[0]
        end_user, app = customers[who]
        outcome, findings, policy_name, rule, index = _pick(rng)
        partial = rng.random() < 0.03
        failed = rng.random() < 0.002
        detectors, coverage = _detectors(rng, findings, partial, failed)
        refused = outcome == "refused"
        blocked = outcome == "blocked"
        failed_upstream = not (refused or blocked) and rng.random() < 0.004
        parts = _prompt(rng)
        # Over the application's history budget, the oldest turns are dropped first.
        trimmed = parts["history"] - int(rng.uniform(450, 600)) if parts["history"] > 600 else 0
        parts["history"] -= trimmed
        # Measured by the provider; nothing is counted for a call it never answered.
        sent = sum(parts.values())
        answered = not (refused or blocked or failed_upstream)
        tokens_in = sent if answered else 0
        tokens_out = int(rng.lognormvariate(5.0, 0.6)) if answered else 0
        cache_hit = outcome == "allowed" and rng.random() < 0.06
        if cache_hit:
            # Served from the cache: no provider call, no tokens, no allowance.
            saved_in, saved_out = tokens_in, tokens_out
            tokens_in = tokens_out = 0
        cost = cost_usd(DEMO.id, MODEL, tokens_in, tokens_out) or Decimal(0)
        policy = policies.get(policy_name) if policy_name else None
        signals: dict[str, Any] = {
            "risk": max((0.9 if k.startswith(("secret", "injection.prompt")) else 0.5
                         for k, _ in findings), default=0.02),
            "risk_band": "high" if blocked else "low",
            "findings": {kind: {"prompt": 1} for kind, _ in findings},
            "coverage": coverage,
            "actions": ACTIONS.get(outcome, []),
        }  # fmt: skip
        if partial or failed:
            signals["partially_checked"] = {"prompt": ["injection"] if partial else ["toxicity"]}
        if policy is not None and rule is not None:
            signals["decided_by"] = {"version": policy.enforced_version or 1, "rules": [rule]}
            signals["deciders"] = [str(policy.id)]
            signals["policies"] = {
                policy.name: {"mode": "enforce", "version": policy.enforced_version or 1,
                              "outcome": outcome, "matched": [rule]}
            }  # fmt: skip
        off_topic = any(kind == "topic.off_scope" for kind, _ in findings)
        shadow = "blocked" if off_topic else outcome
        savings: list[dict[str, Any]] = []
        if cache_hit:
            savings.append(
                {
                    "mechanism": "cache",
                    "basis": "measured",
                    "tokens": saved_in + saved_out,
                    "cost_usd": str(cost_usd(DEMO.id, MODEL, saved_in, saved_out) or 0),
                }
            )
        elif answered and trimmed:
            savings.append(
                {
                    "mechanism": "history_trim",
                    "basis": "measured",
                    "tokens": trimmed,
                    "cost_usd": str(cost_usd(DEMO.id, MODEL, trimmed, 0) or 0),
                }
            )
        if blocked:
            savings.append({"mechanism": "refusal", "basis": "estimated", "prompt_tokens": sent})
        if not refused and rng.random() < 0.3:
            savings.append({"mechanism": "answer_ceiling", "basis": "applied"})
        overhead = round(sum(float(b.get("ms") or 0) for b in detectors["prompt"].values()) * 0.6
                         + rng.uniform(3, 12), 2)  # fmt: skip
        provider_ms = 0.0 if refused or blocked or cache_hit else rng.lognormvariate(6.4, 0.45)
        payloads.append(
            {
                "call_id": str(uuid.uuid4()),
                "organization_id": str(organization_id),
                "application_id": str(app),
                "end_user_id": str(end_user),
                "created_at": at.isoformat(),
                "provider": DEMO.id,
                "model": MODEL,
                "status": "refused" if refused else "blocked" if blocked else
                          "error" if failed_upstream else "ok",
                "tokens_in": tokens_in,
                "tokens_out": tokens_out,
                "cost_usd": str(cost),
                "latency_ms": round(overhead + provider_ms, 2),
                "ttft_ms": round(overhead + provider_ms * 0.35, 2) if provider_ms else None,
                "overhead_ms": overhead,
                "prompt_sha256": f"{rng.getrandbits(256):064x}",
                "response_sha256": f"{rng.getrandbits(256):064x}" if answered else "",
                "risk_score": signals["risk"],
                "outcome": outcome,
                "signals": signals,
                "redactions": 1 if outcome == "redacted" else 0,
                "policy_id": str(policy.id) if policy is not None else None,
                "policy_mode": "enforce" if policy is not None else None,
                "shadow_outcome": shadow,
                "customer_id": who,
                "error_code": REFUSALS[index % 2] if refused else None,
                "finish_reason": None if not answered else
                                 ("length" if rng.random() < 0.02 else "stop"),
                "cache_hit": cache_hit,
                "detectors": detectors,
                "savings": savings,
                "usage_by_reason": (
                    {**parts, "output": tokens_out, "reasoning": 0} if tokens_in else {}
                ),
            }
        )  # fmt: skip

    return payloads


async def seed(
    session: AsyncSession,
    organization_id: uuid.UUID,
    applications: dict[str, uuid.UUID],
    policies: dict[str, Policy],
    reviewer: uuid.UUID,
    support: uuid.UUID,
) -> dict[str, int]:
    rng = random.Random(20261127)
    now = datetime.now(UTC)
    support_bot, demo_app = applications["support"], applications["demo"]
    customers: dict[str, tuple[uuid.UUID, uuid.UUID]] = {}
    names = [f"cust-{2000 + n}" for n in range(CUSTOMERS)]
    demo_names = [f"demo-{3000 + n}" for n in range(DEMO_CUSTOMERS)]
    for name in names + demo_names:
        app = support_bot if name.startswith("cust") else demo_app
        row = EndUser(
            id=uuid.uuid4(),
            organization_id=organization_id,
            application_id=app,
            external_id=name,
            first_seen_at=now - timedelta(days=DAYS),
            last_seen_at=now,
        )
        session.add(row)
        customers[name] = (row.id, app)
    await session.flush()

    payloads = calls(rng, now, organization_id, customers, policies)
    # One test-key call, as the setup checklist's "send a test call" would make.
    first = payloads[0]
    payloads.append({**first, "call_id": str(uuid.uuid4()), "is_test": True,
                     "created_at": (now - timedelta(days=DAYS - 1)).isoformat()})  # fmt: skip
    payloads.sort(key=lambda p: p["created_at"])
    written = 0
    for start in range(0, len(payloads), 500):
        batch = payloads[start : start + 500]
        accepted = await append_batch(session, organization_id, batch)
        await record_runs(session, batch, accepted=accepted)
        await record_usage(session, batch, accepted=accepted)
        await record_savings(session, batch, accepted=accepted)
        await record_flags(session, batch, accepted=accepted, checks=[])
        written += len(accepted)
    await spread_reviews(session, organization_id)

    await _grounding(session, rng, organization_id, support_bot, payloads)
    await _decisions(session, rng, organization_id, reviewer, support, now)
    await _top_ups(session, rng, organization_id, support_bot, customers, support, now)
    await _incidents(session, organization_id, reviewer, now)
    return {"calls": written, "customers": len(customers)}


async def spread_reviews(session: AsyncSession, organization_id: uuid.UUID) -> None:
    """A flag is queued as its call is written: date seeded ones by their call,
    not by when the seed ran."""
    await session.flush()
    await session.execute(
        text("""
            UPDATE governance.review_items r
            SET created_at = c.created_at + interval '2 seconds'
            FROM ledger.call_records c
            WHERE r.organization_id = :org AND r.source = 'flag'
              AND c.organization_id = r.organization_id AND c.call_id = r.call_id
        """),
        {"org": organization_id},
    )


async def _grounding(
    session: AsyncSession,
    rng: random.Random,
    organization_id: uuid.UUID,
    application_id: uuid.UUID,
    payloads: list[dict[str, Any]],
) -> None:
    for p in payloads:
        if p["application_id"] != str(application_id) or p["status"] != "ok":
            continue
        if p.get("is_test") or rng.random() > 0.1:
            continue
        score = round(min(0.999, max(0.01, rng.betavariate(5, 1.6))), 4)
        session.add(
            GroundingCheck(
                call_id=uuid.UUID(p["call_id"]),
                organization_id=organization_id,
                application_id=application_id,
                at=datetime.fromisoformat(p["created_at"]) + timedelta(seconds=2),
                status="checked",
                score=Decimal(str(score)),
                sentences_checked=3 if score < 0.5 else 0,
                unsupported_sentences=1 if score < 0.5 else 0,
                model_version="hhem-2.1-open@de9a5e6/groundedness",
                outcome="flagged" if score < 0.5 else "allowed",
            )
        )
    await session.flush()


async def _decisions(
    session: AsyncSession,
    rng: random.Random,
    organization_id: uuid.UUID,
    reviewer: uuid.UUID,
    support: uuid.UUID,
    now: datetime,
) -> None:
    """Disputes in every state and the flags analysts decided, spread over the month."""
    blocked = (
        (
            await session.execute(
                select(CallRecord)
                .where(
                    CallRecord.organization_id == organization_id,
                    CallRecord.outcome.in_(("blocked", "redacted")),
                    CallRecord.customer_id.like("cust-2%"),
                    CallRecord.is_test.is_(False),
                    CallRecord.created_at < now - timedelta(days=1),
                )
                .order_by(CallRecord.created_at)
            )
        )
        .scalars()
        .all()
    )
    picked = rng.sample(list(blocked), min(36, len(blocked)))
    states = ["open", "upheld", "rejected"]
    for index, call in enumerate(picked):
        status = states[index % 3]
        reason = "own_account_number" if call.outcome == "redacted" else "did_not_mean_that"
        filed = call.created_at + timedelta(hours=rng.uniform(0.5, 6))
        resolved = filed + timedelta(hours=rng.uniform(2, 40)) if status != "open" else None
        if resolved and resolved > now:
            resolved = now - timedelta(minutes=5)
        dispute = Dispute(
            organization_id=organization_id,
            application_id=call.application_id,
            call_id=call.call_id,
            customer_id=call.customer_id or "",
            reason=reason,
            demo=call.provider == DEMO.id,
            filed_by="support" if index % 4 == 0 else "customer",
            filed_by_member=support if index % 4 == 0 else None,
            status=status,
            created_at=filed,
            resolved_at=resolved,
        )
        session.add(dispute)
        await session.flush()
        item = ReviewItem(**from_call(call, "dispute", dispute_id=dispute.id), created_at=filed)
        if status != "open":
            item.status = "overturned" if status == "upheld" else "confirmed"
            item.reason = "false_positive_account_number" if status == "upheld" else "correct"
            item.reviewer_id = reviewer
            item.decided_at = resolved
        session.add(item)
    # Flags the worker queued: most decided, a few left for the analyst.
    flags = (
        (
            await session.execute(
                select(ReviewItem).where(
                    ReviewItem.organization_id == organization_id,
                    ReviewItem.source == "flag",
                    ReviewItem.status == "open",
                    ReviewItem.created_at < now - timedelta(days=2),
                )
            )
        )
        .scalars()
        .all()
    )
    for item in flags:
        if rng.random() < 0.8:
            overturned = rng.random() < 0.18
            item.status = "overturned" if overturned else "confirmed"
            item.reason = "false_positive_other" if overturned else "correct"
            item.reviewer_id = reviewer
            item.decided_at = item.created_at + timedelta(hours=rng.uniform(1, 30))
    await session.flush()


async def _top_ups(
    session: AsyncSession,
    rng: random.Random,
    organization_id: uuid.UUID,
    application_id: uuid.UUID,
    customers: dict[str, tuple[uuid.UUID, uuid.UUID]],
    support: uuid.UUID,
    now: datetime,
) -> None:
    month = (now + IST).date().replace(day=1)
    for name in ("cust-2000", "cust-2001", "cust-2003", "cust-2007"):
        session.add(
            AllowanceTopUp(
                organization_id=organization_id,
                application_id=application_id,
                end_user_id=customers[name][0],
                month=month,
                tokens=rng.choice((5_000, 10_000, 20_000)),
                reason="long_conversations",
                granted_by=support,
                at=now - timedelta(days=rng.uniform(1, 10)),
            )
        )
    await session.flush()


async def _incidents(
    session: AsyncSession, organization_id: uuid.UUID, member: uuid.UUID, now: datetime
) -> None:
    """One built-in alert that fired and was resolved, and the PRD's example open."""
    rules = {
        r.built_in or r.name: r
        for r in (
            await session.execute(
                select(AlertRule).where(AlertRule.organization_id == organization_id)
            )
        ).scalars()
    }
    stories = [
        (
            rules.get("partially_checked_high"),
            now - timedelta(days=9, hours=3),
            "resolved",
            {"value": 31.2, "threshold": 25.0},
        ),
        (
            rules.get("Redaction rate over twice the 7-day average"),
            now - timedelta(days=2, hours=5),
            "acknowledged",
            {"value": 17.4, "threshold": 16.0, "baseline": 8.0},
        ),
    ]
    for rule, opened, status, figures in stories:
        if rule is None:
            continue
        detail = {
            "metric": rule.metric,
            "label": rule.name,
            "unit": "%",
            "window_minutes": rule.window_minutes,
            "comparison": rule.comparison,
            "scope": "whole organisation"
            if rule.application_id is None
            else "Customer Support Bot",
            **figures,
        }
        incident = Incident(
            id=uuid.uuid4(),
            organization_id=organization_id,
            application_id=rule.application_id,
            rule_id=rule.id,
            kind="alert",
            title=rule.name,
            severity="warning",
            status=status,
            opened_at=opened,
            last_fired_at=opened + timedelta(minutes=40),
            fires=41,
            acknowledged_at=opened + timedelta(minutes=12),
            acknowledged_by=member,
            resolved_at=opened + timedelta(hours=2) if status == "resolved" else None,
            resolved_by=member if status == "resolved" else None,
            detail=detail,
        )
        session.add(incident)
        await session.flush()
        events = [
            ("opened", opened, None, detail),
            ("acknowledged", opened + timedelta(minutes=12), member, {}),
            ("cleared", opened + timedelta(minutes=55), None, {}),
        ]
        if status == "resolved":
            events.append(("resolved", opened + timedelta(hours=2), member, {"reason": "expected"}))
        for kind, at, who, body in events:
            session.add(
                IncidentEvent(
                    organization_id=organization_id,
                    incident_id=incident.id,
                    kind=kind,
                    member_id=who,
                    detail=body,
                    at=at,
                )
            )
    await session.flush()
