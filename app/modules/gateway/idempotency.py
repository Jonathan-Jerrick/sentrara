"""Retries that cost nothing twice.

An entry belongs to one application, one customer (an anonymous caller is its
own scope) and one key, and holds a SHA-256 of the request it answered: the
same key from another customer is a different entry, and the same key with a
different request is refused rather than answered with someone else's reply.

A call claims its key before it reaches the provider and settles it with what
it came to, streamed or whole, so the key names one call however often it is
sent: a retry while the call is answered waits, a retry after it is replayed,
and a call that ends unsettled (a provider error) frees the key.

If Redis is unreachable the call proceeds as a new one: a duplicate charge is
a smaller failure than refusing traffic. The stored body is answer text, so it
is sealed and bound to the application, the customer and the Redis key.
"""

from __future__ import annotations

import contextlib
import hashlib
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidTag

from app.core import jsonio
from app.core.config import get_settings
from app.core.crypto import Vault, open_value, seal_value
from app.core.logging import get_logger
from app.db.redis import UNAVAILABLE, Purpose, client, run_script

logger = get_logger(__name__)

# How long a claim stands while its call is answered. A call that never
# settles, such as one cut short by a restart, frees its key after this.
PENDING_S = 600

# Deletes the claim only if it is still this call's own, unsettled one.
_RELEASE = (
    "if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) end return 0"
)

# Fields that do not change the answer. `stream` does: the reply has another shape.
_IGNORED = frozenset({"messages", "model", "stream_options", "user", "metadata"})


def fingerprint(*, model: str, payload: dict[str, Any], documents: str) -> str:
    """SHA-256 of the request as the client sent it: model, messages, tools,
    documents and every parameter that changes the answer."""
    material = {
        "model": model,
        "messages": payload.get("messages"),
        "documents": documents,
        "params": {k: v for k, v in payload.items() if k not in _IGNORED},
    }
    return hashlib.sha256(jsonio.dumps(material, sort_keys=True)).hexdigest()


def _scope(customer: str | None) -> str:
    # Hashed so a customer id in a key name is neither readable nor ambiguous.
    return "anon" if customer is None else hashlib.sha256(customer.encode()).hexdigest()[:32]


def _key(application_id: Any, customer: str | None, supplied: str) -> str:
    return f"idem:{application_id}:{_scope(customer)}:{supplied[:128]}"


def _binding(application_id: Any, customer: str | None, key: str) -> str:
    return f"{application_id}:{customer or ''}:{key}"


@dataclass(frozen=True, slots=True)
class Stored:
    """What the first attempt came to: an answer body, or a policy block's
    customer message, with its call id and outcome; or that it is still being
    answered."""

    fingerprint: str
    call_id: str
    outcome: str
    body: dict[str, Any] | None = None
    blocked_message: str | None = None
    pending: bool = False


@dataclass(frozen=True, slots=True)
class Claim:
    """A call's hold on its key. An empty token holds nothing (Redis was down)."""

    key: str
    token: str


async def lookup(application_id: Any, customer: str | None, supplied: str) -> Stored | None:
    key = _key(application_id, customer, supplied)
    redis = client(Purpose.IDEMPOTENCY)
    try:
        stored = await redis.get(key)
    except UNAVAILABLE:
        logger.warning("idempotency store unavailable, treating the call as new")
        return None
    if not stored:
        return None
    try:
        opened = open_value(
            stored,
            vault=Vault.IDEMPOTENCY,
            key_hex=get_settings().credential_key,
            bound_to=_binding(application_id, customer, key),
        )
        entry: dict[str, Any] = jsonio.loads(opened or b"null")
        return Stored(
            fingerprint=str(entry["fingerprint"]),
            call_id=str(entry["call_id"]),
            outcome=str(entry["outcome"]),
            body=dict(entry["body"]) if entry.get("body") is not None else None,
            blocked_message=entry.get("blocked_message"),
            pending=bool(entry.get("pending")),
        )
    except (InvalidTag, KeyError, TypeError, ValueError):
        # Tampered, moved or from an older build: a miss costs one duplicate call.
        logger.warning("discarding an unreadable idempotency entry")
        with contextlib.suppress(Exception):
            await redis.delete(key)
        return None


async def remember(
    application_id: Any,
    customer: str | None,
    supplied: str,
    *,
    fingerprint: str,
    call_id: Any,
    outcome: str,
    body: dict[str, Any] | None = None,
    blocked_message: str | None = None,
) -> None:
    key = _key(application_id, customer, supplied)
    entry = {
        "fingerprint": fingerprint,
        "call_id": str(call_id),
        "outcome": outcome,
        "body": body,
        "blocked_message": blocked_message,
    }
    try:
        sealed = seal_value(
            jsonio.dumps(entry),
            vault=Vault.IDEMPOTENCY,
            key_hex=get_settings().credential_key,
            bound_to=_binding(application_id, customer, key),
        )
        await client(Purpose.IDEMPOTENCY).set(key, sealed, ex=get_settings().idempotency_ttl_s)
    except UNAVAILABLE:
        logger.warning("could not store an idempotency entry")


async def claim(
    application_id: Any, customer: str | None, supplied: str, *, fingerprint: str, call_id: Any
) -> Claim | None:
    """Hold the key for this call; None if another call holds it."""
    key = _key(application_id, customer, supplied)
    entry = {"fingerprint": fingerprint, "call_id": str(call_id), "outcome": "", "pending": True}
    token = seal_value(
        jsonio.dumps(entry),
        vault=Vault.IDEMPOTENCY,
        key_hex=get_settings().credential_key,
        bound_to=_binding(application_id, customer, key),
    )
    try:
        taken = await client(Purpose.IDEMPOTENCY).set(key, token, ex=PENDING_S, nx=True)
    except UNAVAILABLE:
        logger.warning("idempotency store unavailable, treating the call as new")
        return Claim(key, "")
    return Claim(key, token) if taken else None


async def release(held: Claim) -> None:
    """Free a key whose call ended without settling it."""
    if not held.token:
        return
    try:
        await run_script(Purpose.IDEMPOTENCY, _RELEASE, [held.key], [held.token])
    except UNAVAILABLE:
        logger.warning("could not free an idempotency key; it expires on its own")
