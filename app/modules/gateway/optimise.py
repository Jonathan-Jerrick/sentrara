"""Spending fewer tokens on the same answer, and saying where tokens went.

Every function here works on the message list about to be forwarded and returns
how much it changed, so the call record can carry a savings event for it.

Usage by reason is an estimate. The provider reports prompt tokens as one
number; this splits it across the system prompt, earlier turns, the latest
message and grounding documents in proportion to their characters. Characters
are not tokens, so the split is approximate, and it is labelled as such
wherever it is shown. The parts always sum to the provider's own count.
"""

from __future__ import annotations

import hashlib
import math
import re
from typing import Any

from app.core import jsonio

SYSTEM_ROLES = frozenset({"system", "developer"})
# Characters per token, for estimates made before the provider has counted.
CHARS_PER_TOKEN = 4
# Passages shorter than this are phrases, not documents, and are left alone.
MIN_PASSAGE_CHARS = 40
REASONS = ("system", "history", "latest", "documents", "output", "reasoning")

# Models that take `reasoning_effort` and spend hidden tokens without it.
_REASONING = re.compile(r"(^|/)(gpt-oss|o[1-9])([-_.]|$)")

# Request fields that change the answer and so belong in the cache key.
_IRRELEVANT = frozenset({"messages", "stream", "stream_options", "user", "model", "metadata"})


def estimate_tokens(chars: int) -> int:
    return math.ceil(chars / CHARS_PER_TOKEN) if chars > 0 else 0


def _text(message: dict[str, Any]) -> str:
    content = message.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(str(part.get("text", "")) for part in content if isinstance(part, dict))
    return ""


def message_chars(messages: list[dict[str, Any]]) -> int:
    return sum(len(_text(m)) for m in messages)


def _latest(messages: list[dict[str, Any]]) -> int:
    for index in range(len(messages) - 1, -1, -1):
        if messages[index].get("role") not in SYSTEM_ROLES:
            return index
    return len(messages) - 1


# ---------------------------------------------------------------------------
# usage by reason
# ---------------------------------------------------------------------------


def reason_chars(messages: list[dict[str, Any]], passages: list[str]) -> dict[str, int]:
    """Characters of the forwarded prompt by reason."""
    chars = dict.fromkeys(("system", "history", "latest", "documents"), 0)
    latest = _latest(messages)
    for index, message in enumerate(messages):
        text = _text(message)
        documents = min(len(text), sum(len(p) * text.count(p) for p in passages if p))
        if message.get("role") in SYSTEM_ROLES:
            reason = "system"
        elif index == latest:
            reason = "latest"
        else:
            reason = "history"
        chars[reason] += len(text) - documents
        chars["documents"] += documents
    return chars


def apportion(tokens: int, weights: dict[str, int]) -> dict[str, int]:
    """Split `tokens` in proportion to `weights`, summing exactly to `tokens`.

    Largest remainder, so rounding never creates or loses a token.
    """
    total = sum(weights.values())
    if tokens <= 0:
        return dict.fromkeys(weights, 0)
    if total <= 0:
        out = dict.fromkeys(weights, 0)
        out["latest" if "latest" in out else next(iter(out))] = tokens
        return out
    exact = {k: tokens * w / total for k, w in weights.items()}
    out = {k: int(v) for k, v in exact.items()}
    for key in sorted(exact, key=lambda k: exact[k] - out[k], reverse=True)[
        : tokens - sum(out.values())
    ]:
        out[key] += 1
    return out


def usage_by_reason(
    messages: list[dict[str, Any]],
    passages: list[str],
    *,
    tokens_in: int,
    tokens_out: int,
    tokens_reasoning: int,
) -> dict[str, int]:
    prompt = apportion(tokens_in, reason_chars(messages, passages))
    reasoning = max(0, min(tokens_reasoning, tokens_out))
    return {**prompt, "output": tokens_out - reasoning, "reasoning": reasoning}


# ---------------------------------------------------------------------------
# the optimisations
# ---------------------------------------------------------------------------


def trim_history(messages: list[dict[str, Any]], budget_tokens: int) -> int:
    """Drop the oldest turns until earlier turns fit the budget. Returns
    characters removed.

    The system prompt and the latest message always stay, and so does the most
    recent history that fits. A tool result whose call was dropped goes too,
    because a provider rejects one without the other.
    """
    if budget_tokens <= 0:
        return 0
    latest = _latest(messages)
    history = [
        i for i, m in enumerate(messages) if m.get("role") not in SYSTEM_ROLES and i != latest
    ]
    used, kept = 0, set()
    for index in reversed(history):
        cost = estimate_tokens(len(_text(messages[index])))
        if used + cost > budget_tokens:
            break
        kept.add(index)
        used += cost
    dropped = {i for i in history if i not in kept}
    for index in sorted(kept):
        if messages[index].get("role") == "tool":
            dropped.add(index)
            kept.discard(index)
        else:
            break
    if not dropped:
        return 0
    removed = sum(len(_text(messages[i])) for i in dropped)
    messages[:] = [m for i, m in enumerate(messages) if i not in dropped]
    return removed


def dedupe_passages(messages: list[dict[str, Any]], passages: list[str]) -> int:
    """Send each grounding passage once: later copies inside the messages are
    removed. Returns characters removed."""
    removed = 0
    seen: set[str] = set()
    for passage in sorted(
        {p for p in passages if len(p) >= MIN_PASSAGE_CHARS}, key=len, reverse=True
    ):
        for message in messages:
            content = message.get("content")
            if isinstance(content, str):
                message["content"], cut = _drop_repeats(content, passage, seen)
                removed += cut
            elif isinstance(content, list):
                for part in content:
                    if isinstance(part, dict) and isinstance(part.get("text"), str):
                        part["text"], cut = _drop_repeats(part["text"], passage, seen)
                        removed += cut
    return removed


def _drop_repeats(text: str, passage: str, seen: set[str]) -> tuple[str, int]:
    if passage not in text:
        return text, 0
    first = passage not in seen
    seen.add(passage)
    head, sep, tail = text.partition(passage) if first else ("", "", text)
    remainder = tail.replace(passage, "")
    return head + sep + remainder, len(tail) - len(remainder)


# Bytes per token for reserving an allowance before the call. The provider's
# tokenizers are byte-level: an English token is usually 3-5 bytes, a Devanagari
# or Tamil character alone is 3. Dividing the request's bytes by 3 errs high by
# about a third on English and more on Indian scripts, so a reservation rarely
# falls short; the real count replaces it once the call is recorded.
RESERVE_BYTES_PER_TOKEN = 3


def estimate_prompt_tokens(payload: dict[str, Any]) -> int:
    """A conservative count of what the provider will bill for the prompt: the
    messages and any tool definitions as JSON, which also counts their framing."""
    sent = jsonio.dumps([payload.get("messages"), payload.get("tools")])
    return math.ceil(len(sent) / RESERVE_BYTES_PER_TOKEN)


def answer_ceiling(payload: dict[str, Any], application: Any, default: int) -> int:
    """The most the answer may use: the request's own cap, else the application's,
    else `default`; the application's ceiling still applies to a larger request."""
    asked = payload.get("max_completion_tokens", payload.get("max_tokens"))
    own = (
        application.max_answer_tokens
        if application.cap_answer_length and application.max_answer_tokens > 0
        else None
    )
    if isinstance(asked, int) and not isinstance(asked, bool) and asked > 0:
        return min(asked, own) if own else asked
    return own or default


def cap_answer(payload: dict[str, Any], ceiling: int) -> bool:
    """Set the answer-length ceiling when the app sent none or a larger one."""
    if ceiling <= 0:
        return False
    field = "max_completion_tokens" if "max_completion_tokens" in payload else "max_tokens"
    asked = payload.get(field)
    if isinstance(asked, int) and 0 < asked <= ceiling:
        return False
    payload[field] = ceiling
    return True


def default_reasoning(payload: dict[str, Any], model: str) -> bool:
    """Ask a reasoning model for low effort when the app did not choose."""
    if "reasoning_effort" in payload or not _REASONING.search(model):
        return False
    payload["reasoning_effort"] = "low"
    return True


# ---------------------------------------------------------------------------
# the answer cache
# ---------------------------------------------------------------------------


def cache_key(
    *, application_id: Any, is_test: bool, model: str, payload: dict[str, Any], documents: str
) -> str:
    """Everything that changes the answer, and nothing that does not.

    The application is in the key, so an answer is never served to another
    application; so is the key's mode, so a mock answer never reaches a live call.
    """
    material = {
        "application": str(application_id),
        "test": is_test,
        "model": model,
        "messages": payload.get("messages"),
        "documents": documents,
        "params": {k: v for k, v in sorted(payload.items()) if k not in _IRRELEVANT},
    }
    digest = hashlib.sha256(jsonio.dumps(material, sort_keys=True)).hexdigest()
    return f"answer:{application_id}:{digest}"
