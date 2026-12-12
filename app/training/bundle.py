"""The training bundle: every sample still sealed under its customer's data key,
the wrapped keys, labels joined from disputes and review decisions, and a
manifest of counts. The whole file is sealed again under a key derived from
TRAINING_KEY, so it reads as noise without it. Nothing is decrypted here."""

from __future__ import annotations

import hashlib
import secrets
from collections import Counter
from datetime import UTC, datetime
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import jsonio
from app.db.models import CallRecord, DataKey, Dispute, ReviewItem, TrainingSample
from app.modules.privacy import keys
from app.providers.registry import DEMO

MAGIC = b"CPB1"
PURPOSE = b"sentrara/training/bundle/v1"
BOUND = b"sentrara-training-bundle"


def bundle_key(training_key: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=PURPOSE).derive(training_key)


def seal(contents: dict[str, Any], training_key: bytes) -> bytes:
    nonce = secrets.token_bytes(12)
    body = AESGCM(bundle_key(training_key)).encrypt(nonce, jsonio.dumps(contents), BOUND)
    return MAGIC + nonce + body


def open_bundle(raw: bytes, training_key: bytes) -> dict[str, Any]:
    if raw[:4] != MAGIC:
        raise ValueError("not a training bundle")
    opened: dict[str, Any] = jsonio.loads(
        AESGCM(bundle_key(training_key)).decrypt(raw[4:16], raw[16:], BOUND)
    )
    return opened


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


async def gather(
    session: AsyncSession, since: datetime, *, include_demo: bool = False
) -> dict[str, Any]:
    """Samples since `since`, with their keys and person-made labels. Samples on
    calls the demo model answered (the seed's) are left out, with their disputes
    and reviews, unless `include_demo` asks for them for a demo run of the loop."""
    samples = list(
        (
            await session.execute(
                select(TrainingSample)
                .where(TrainingSample.created_at >= since)
                .order_by(TrainingSample.created_at)
            )
        )
        .scalars()
        .all()
    )
    left_out = 0
    if samples and not include_demo:
        demo = set(
            (
                await session.execute(
                    select(CallRecord.call_id).where(
                        CallRecord.call_id.in_({s.call_id for s in samples}),
                        CallRecord.provider == DEMO.id,
                    )
                )
            ).scalars()
        )
        left_out = sum(1 for s in samples if s.call_id in demo)
        samples = [s for s in samples if s.call_id not in demo]
    users = {s.end_user_id for s in samples}
    calls = {s.call_id for s in samples}
    wrapped = (
        {
            str(k.end_user_id): {
                "organization_id": str(k.organization_id),
                "wrapped": k.wrapped_key,
            }
            for k in (
                await session.execute(select(DataKey).where(DataKey.end_user_id.in_(users)))
            ).scalars()
        }
        if users
        else {}
    )
    disputes: dict[str, dict[str, Any]] = {}
    reviews: dict[str, dict[str, Any]] = {}
    if calls:
        for dispute in (
            await session.execute(
                select(Dispute).where(Dispute.call_id.in_(calls)).order_by(Dispute.created_at)
            )
        ).scalars():
            disputes[str(dispute.call_id)] = {"status": dispute.status, "reason": dispute.reason}
        for item in (
            await session.execute(
                select(ReviewItem)
                .where(
                    ReviewItem.call_id.in_(calls),
                    ReviewItem.status != "open",
                    # Whether to suspend someone says nothing about whether a call was an attack.
                    ReviewItem.source != "suspension",
                )
                .order_by(ReviewItem.created_at)
            )
        ).scalars():
            # The detectors whose findings the person ruled on: a decision on an
            # abuse flag says nothing about injection.
            reviews[str(item.call_id)] = {
                "decision": item.status,
                "reason": item.reason,
                "detectors": list(item.detectors or []),
            }

    rows: list[dict[str, Any]] = []
    tally: Counter[str] = Counter()
    by_org: Counter[str] = Counter()
    for sample in samples:
        if str(sample.end_user_id) not in wrapped:
            continue
        labels = dict(sample.labels or {})
        call = str(sample.call_id)
        if call in disputes:
            labels["dispute"] = disputes[call]
        if call in reviews:
            labels["review"] = reviews[call]
        rows.append(
            {
                "id": str(sample.id),
                "organization_id": str(sample.organization_id),
                "end_user_id": str(sample.end_user_id),
                "call_id": call,
                "created_at": sample.created_at.isoformat(),
                "binding": keys.sample_binding(
                    sample.organization_id, sample.end_user_id, sample.call_id
                ),
                "ciphertext": sample.ciphertext,
                "labels": labels,
            }
        )
        by_org[str(sample.organization_id)] += 1
        tally[f"decision.{labels.get('decision')}"] += 1
        if (labels.get("injection") or {}).get("signal"):
            tally[str(labels["injection"]["signal"])] += 1
        if "dispute" in labels:
            tally[f"dispute.{labels['dispute']['status']}"] += 1
        if "review" in labels:
            tally[f"review.{labels['review']['decision']}"] += 1
        if labels.get("answer"):
            tally["with_answer"] += 1
    return {
        "version": 1,
        "exported_at": datetime.now(UTC).isoformat(),
        "since": since.isoformat(),
        "keys": {k: v for k, v in wrapped.items() if any(r["end_user_id"] == k for r in rows)},
        "samples": rows,
        "manifest": {
            "samples": len(rows),
            "customers": len({r["end_user_id"] for r in rows}),
            "by_organization": dict(by_org),
            "labels": dict(sorted(tally.items())),
            "demo_included": include_demo,
            "demo_left_out": left_out,
        },
    }
