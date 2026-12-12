"""Scores of text already checked. Chat apps resend the whole conversation every
turn, so each earlier turn, each document and the newest turn is a segment,
scored once and remembered for an hour under an HMAC of its text. The value is
the detector's numbers for that segment, never the text, and a hit counts as
checked: results are the same with or without it."""

from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import hmac
import time
from typing import Any, Protocol

from app.core import jsonio
from app.core.config import get_settings
from app.core.crypto import derived_key
from app.core.logging import get_logger
from app.db.redis import UNAVAILABLE, Purpose, client
from app.modules.detect.base import Scan, ScanContext, Side

logger = get_logger(__name__)

_PURPOSE = "sentrara/redis/segment-scores/v1"
_PREFIX = "seg:"
# A conversation resends its history within minutes; an hour covers it. At 24 h
# a day's traffic filled the cache, it stopped storing, and every turn was
# scored from scratch: three times the model time and 30% partly checked.
TTL_S = 60 * 60
# Redis runs `noeviction` to protect the record stream, so nothing evicts here.
# Past MAX_ENTRIES new scores are still kept, briefly, so a full cache serves the
# conversations under way instead of none; past CEILING (about 26 MB) none are.
MAX_ENTRIES = 50_000
SHORT_TTL_S = 5 * 60
CEILING = 100_000
# A cache that is slow to answer is skipped rather than waited on.
_READ_TIMEOUT_S = 0.05


# One segment: its role, the text the detector will read, and whether some or all
# of it was left out for the detector's text budget.
Part = tuple[str, str, bool]


class Segmented(Protocol):
    """A detector that scores a call segment by segment."""

    name: str
    version: str

    def segments(self, text: str, where: Side, context: ScanContext) -> list[Part]:
        """(role, text, clipped) triples, most important first: text past the
        detector's budget is cut off (`clipped`) or the segment left empty."""
        ...

    def score(self, segment: str, context: ScanContext) -> dict[str, Any]:
        """One segment's numbers; `stopped` set when the deadline cut it short."""
        ...

    def combine(self, parts: list[tuple[str, dict[str, Any] | None]]) -> Scan:
        """The detector's finding from each segment's numbers (None: not scored)."""
        ...


def key(scope: str, version: str, text: str) -> str:
    secret = derived_key(get_settings().credential_key or "", _PURPOSE)
    message = f"{scope}\x00{version}\x00{text}".encode()
    return _PREFIX + hmac.new(secret, message, hashlib.sha256).hexdigest()


def run(detector: Segmented, text: str, where: Side, context: ScanContext | None) -> Scan:
    """Score each segment not already known, most important first. In the acting
    stage an earlier turn is taken from the cache or left for the earlier stage,
    which spends only the time left once every detector has read the newest turn:
    history must never cost the checks that can block a call."""
    context = context or ScanContext()
    parts: list[tuple[str, str, dict[str, Any] | None]]
    clipped: list[bool]
    if context.stage == "earlier":
        carried = list(context.carried.get(detector.name) or [])
        parts = [(role, segment, known) for role, segment, known, _ in carried]
        clipped = [cut for _, _, _, cut in carried]
    else:
        planned = [
            (role, segment, cut)
            for role, segment, cut in detector.segments(text, where, context)
            if segment.strip() or cut
        ]
        parts = [(role, segment, None) for role, segment, _ in planned]
        clipped = [cut for _, _, cut in planned]
    progress = None
    if context.progress is not None and context.stage != "earlier":
        progress = context.progress.setdefault(
            detector.name,
            {"roles": [role for role, _, _ in parts], "clipped": list(clipped), "done": {}},
        )
    fresh: dict[str, dict[str, Any]] = {}
    scored = hits = pending = windows = 0
    for index, (role, segment, known) in enumerate(parts):
        if known is not None or not segment.strip():
            continue
        name = key(context.cache_scope, detector.version, segment) if context.cache_scope else ""
        found = context.cached.get(name) if name else None
        if found is not None:
            parts[index] = (role, segment, found)
            hits += 1
            if progress is not None:
                progress["done"][index] = found
            continue
        if context.stage == "acting" and role == "earlier":
            pending += 1
            continue
        if scored and context.deadline is not None and time.perf_counter() > context.deadline:
            continue
        own = context
        if role == "newest" and context.newest_deadline is not None:
            own = dataclasses.replace(context, deadline=context.newest_deadline)
        value = detector.score(segment, own)
        scored += 1
        windows += int(value.get("w") or 0)
        if name and not value.get("stopped"):
            fresh[name] = value
        parts[index] = (role, segment, value)
        if progress is not None:
            progress["done"][index] = value
    scan = detector.combine(
        [(role, _cut(value, clipped[i])) for i, (role, _, value) in enumerate(parts)]
    )
    scan.detail = {
        **scan.detail,
        "windows": windows,
        "segments": len(parts),
        "cached": hits,
    }
    scan.fresh = fresh
    scan.pending = pending
    # The text stays with the call in memory, for the earlier stage only.
    scan.parts = (
        [(role, segment, value, clipped[i]) for i, (role, segment, value) in enumerate(parts)]
        if pending
        else []
    )
    return scan


def _cut(value: dict[str, Any] | None, clipped: bool) -> dict[str, Any] | None:
    """A segment the budget cut short was not read whole, whatever its score."""
    if value is None or not clipped:
        return value
    return {**value, "c": True}


def salvage(detector: Segmented, progress: dict[str, Any] | None) -> Scan | None:
    """What a run that missed its deadline had read by then, or None if nothing."""
    if not progress or not progress.get("done"):
        return None
    done = dict(progress["done"])
    roles = list(progress["roles"])
    clipped = list(progress["clipped"])
    return detector.combine(
        [(role, _cut(done.get(index), clipped[index])) for index, role in enumerate(roles)]
    )


async def lookup(keys: list[str]) -> dict[str, dict[str, Any]]:
    if not keys:
        return {}
    try:
        values = await asyncio.wait_for(
            client(Purpose.SEGMENTS).mget(keys), timeout=_READ_TIMEOUT_S
        )
    except UNAVAILABLE:
        return {}
    found: dict[str, dict[str, Any]] = {}
    for name, raw in zip(keys, values, strict=True):
        if raw is None:
            continue
        try:
            value = jsonio.loads(raw)
        except jsonio.JSONDecodeError:
            continue
        if isinstance(value, dict):
            found[name] = value
    return found


_writes = 0
_size = 0


def ttl_for(size: int) -> int | None:
    """How long a new score is kept at this cache size; None: not stored."""
    if size >= CEILING:
        return None
    return SHORT_TTL_S if size >= MAX_ENTRIES else TTL_S


async def store(entries: dict[str, dict[str, Any]]) -> None:
    global _writes, _size
    if not entries:
        return
    redis = client(Purpose.SEGMENTS)
    try:
        if _writes % 100 == 0:
            _size = int(await redis.dbsize())
        _writes += 1
        ttl = ttl_for(_size)
        if ttl is None:
            return
        async with redis.pipeline(transaction=False) as batch:
            for name, value in entries.items():
                batch.set(name, jsonio.dumps(value), ex=ttl)
            await batch.execute()
    except UNAVAILABLE:
        logger.warning("segment cache unavailable, scores not stored")
