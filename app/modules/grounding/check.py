"""The groundedness check: was the answer supported by the documents sent with it?

Runs in the gateway process, after the answer has gone, because the answer and
the documents are text and text never enters the queue. What leaves is a
follow-up record with the score and counts, which the worker stores beside the
call (`grounding.service`).

Bounded, because HHEM's cost grows fast with length (about 0.45 s at 230
tokens, 3.3 s at 1,200, 27 s at 4,700, on one thread): one worker thread and a
queue of eight. A check that would wait behind a full queue is recorded as
`skipped_busy`, and one longer than 1,500 tokens as `skipped_too_long` rather
than scored on truncated evidence, which would call a supported answer
unsupported because its support was cut off.

The whole answer is scored once. Only when it falls below the line is it scored
sentence by sentence (at most eight), to count the unsupported ones.
"""

from __future__ import annotations

import asyncio
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from app.core.logging import get_logger
from app.ml import runtime
from app.ml.registry import GROUNDEDNESS, HHEM_PROMPT
from app.modules.governance import engine as governance
from app.modules.governance.rules import Phase
from app.modules.ledger.emit import emit

logger = get_logger(__name__)

THRESHOLD = 0.5
MAX_TOKENS = GROUNDEDNESS.max_tokens
MAX_SENTENCES = 8
QUEUE = 8
VERSION = f"hhem-2.1-open@{GROUNDEDNESS.revision[:7]}/{GROUNDEDNESS.key}"
RECORD_TYPE = "grounding"

# Lowest priority of anything here: the answer has already gone.
_executor = ThreadPoolExecutor(
    max_workers=1, thread_name_prefix="grounding", initializer=runtime.lower_priority(19)
)
_lock = threading.Lock()
_in_flight = 0
_tasks: set[asyncio.Task[None]] = set()

_SENTENCE = re.compile(r"(?<=[.!?])\s+")


@dataclass(slots=True)
class Result:
    status: str
    score: float | None = None
    sentences_checked: int = 0
    unsupported_sentences: int = 0


def _probability(model: Any, premise: str, hypothesis: str) -> float | None:
    """None when premise and hypothesis together are over the limit."""
    text = HHEM_PROMPT.format(premise=premise, hypothesis=hypothesis)
    if runtime.clip(text, MAX_TOKENS)[1]:
        # Over the limit by length alone: skipped without tokenizing it.
        return None
    ids = model.ids(text)
    return None if len(ids) > MAX_TOKENS else float(model.probability(ids))


def score(premise: str, answer: str) -> Result:
    """Synchronous; runs on the grounding thread."""
    model = runtime.load(GROUNDEDNESS.key)
    if model is None:
        return Result("failed")
    whole = _probability(model, premise, answer)
    if whole is None:
        return Result("skipped_too_long")
    result = Result("checked", score=whole)
    if whole < THRESHOLD:
        sentences = [s for s in _SENTENCE.split(answer.strip()) if s.strip()][:MAX_SENTENCES]
        for sentence in sentences:
            # Each sentence is shorter than the whole answer, so it fits.
            value = _probability(model, premise, sentence)
            result.sentences_checked += 1
            result.unsupported_sentences += int(value is not None and value < THRESHOLD)
    return result


def _take_slot() -> bool:
    global _in_flight
    with _lock:
        # One running and eight waiting.
        if _in_flight >= QUEUE + 1:
            return False
        _in_flight += 1
        return True


def _release_slot() -> None:
    global _in_flight
    with _lock:
        _in_flight -= 1


def _record(context: Any, result: Result) -> dict[str, Any]:
    verdict = governance.judge(
        context.inspection.policies,
        findings={},
        metrics={"groundedness": result.score} if result.score is not None else {},
        phase=Phase.BACKGROUND,
    )
    return {
        "type": RECORD_TYPE,
        "call_id": str(context.call_id),
        "organization_id": str(context.application.organization_id),
        "application_id": str(context.application.id),
        "is_test": context.is_test,
        "at": datetime.now(UTC).isoformat(),
        "status": result.status,
        "score": round(result.score, 4) if result.score is not None else None,
        "sentences_checked": result.sentences_checked,
        "unsupported_sentences": result.unsupported_sentences,
        "model_version": VERSION,
        "outcome": verdict.outcome,
        "shadow_outcome": verdict.shadow,
        "policy_id": verdict.policy_id,
    }


async def _run(context: Any, premise: str, answer: str) -> None:
    try:
        loop = asyncio.get_running_loop()
        result = await loop.run_in_executor(_executor, score, premise, answer)
    except Exception as exc:  # noqa: BLE001 - a check after the answer may never fail anything
        # The type only: an exception message could quote its input.
        logger.warning(
            "groundedness check failed",
            extra={"call_id": str(context.call_id), "error": type(exc).__name__},
        )
        result = Result("failed")
    finally:
        _release_slot()
    await emit(_record(context, result))


async def _skip(context: Any) -> None:
    await emit(_record(context, Result("skipped_busy")))


def schedule(context: Any, answer: str) -> None:
    """Check an answer that has already gone out, if the request carried
    documents. Never raises and never waits."""
    if not context.grounding or not answer.strip():
        return
    premise = "\n\n".join(d["text"] for d in context.grounding if d.get("text"))
    if not premise.strip():
        return
    if not _take_slot():
        task = asyncio.ensure_future(_skip(context))
    else:
        task = asyncio.ensure_future(_run(context, premise, answer))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)


async def drain(timeout_s: float = 30.0) -> None:
    """Let scheduled checks finish and record. At shutdown, and in tests."""
    if _tasks:
        await asyncio.wait(set(_tasks), timeout=timeout_s)
