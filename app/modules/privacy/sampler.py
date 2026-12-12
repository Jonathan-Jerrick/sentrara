"""Training samples, taken in the gateway after the answer has gone, and sealed with
the customer's data key on a background thread; only ciphertext reaches the record
stream. Taken only for a consenting customer of an organisation with training on, on
a live key, when every personal-data detector ran fully on that side.

No message with personal data is kept. A sample is skipped when any personal-data or
credential finding fired on either side, and a message is left out when a stricter
sweep finds anything: the name and address model at a recall-first line (see
`detect.entities`) and the loose shapes below. Nobody can read the text to label
personal data in it, so such samples could never teach the PII model anything.
"""

from __future__ import annotations

import asyncio
import re
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from app.core import jsonio
from app.core.logging import get_logger
from app.ml import runtime
from app.modules.ledger.emit import emit
from app.modules.privacy import keys

if TYPE_CHECKING:
    from app.modules.detect.pipeline import Assessment
    from app.modules.gateway.pipeline import Context

logger = get_logger(__name__)

RECORD_TYPE = "training_sample"
# The detectors that find personal data; a side is sampled only if each ran fully.
PII_DETECTORS = ("patterns", "entities")
PERSONAL = ("pii.", "secret.")
# Shapes a personal value or credential can take, without the checksums and exact
# formats the enforcing patterns need: six or more digits in a run, anything around
# an @, PAN-shaped in any case, an id of letters and digits, a token of twenty or
# more characters (key-shaped), an IP, a numeric date.
LOOSE = re.compile(
    r"(?<!\d)\d(?:[ -]?\d){5,}(?!\d)"
    r"|\S+@\S+\.\S+"
    r"|\b[a-z]{5}\d{4}[a-z]\b"
    r"|\b(?=[a-z0-9]*\d)(?=[a-z0-9]*[a-z])[a-z0-9]{8,}\b"
    r"|[\w-]{20,}"
    r"|\b\d{1,3}(?:\.\d{1,3}){3}\b"
    r"|\b\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}\b",
    re.IGNORECASE,
)

# One thread at the lowest priority: sealing is never worth a live call's CPU.
_executor = ThreadPoolExecutor(
    max_workers=1, thread_name_prefix="training", initializer=runtime.lower_priority(19)
)
_tasks: set[asyncio.Future[Any]] = set()


def is_sample(record: dict[str, Any]) -> bool:
    return record.get("type") == RECORD_TYPE


def fully_checked(assessment: Assessment | None) -> bool:
    if assessment is None:
        return False
    found = {result.detector: result for result in assessment.results}
    return all(
        name in found and not found[name].degraded and not found[name].skipped
        for name in PII_DETECTORS
    )


def personal(assessment: Assessment | None) -> bool:
    """Any personal-data or credential finding on this side, at the enforcing lines."""
    return assessment is not None and any(
        signal.kind.startswith(PERSONAL) for signal in assessment.signals
    )


def swept(text: str, assessment: Assessment | None) -> bool:
    """Whether the stricter sweep finds anything in `text`."""
    if LOOSE.search(text):
        return True
    return assessment is not None and any(result.sweep for result in assessment.results)


def _injection(assessment: Assessment) -> dict[str, Any]:
    for result in assessment.results:
        if result.detector == "injection":
            fired = next((s for s in result.signals if s.kind.startswith("injection.")), None)
            return {
                "score": result.detail.get("score"),
                "signal": fired.kind if fired else None,
            }
    return {"score": None, "signal": None}


def schedule(
    context: Context,
    outcome: str,
    answer: str | None = None,
    answer_side: Assessment | None = None,
) -> None:
    """Take a sample of this call if it qualifies. Never raises and never waits."""
    if not context.training or context.end_user_id is None or context.focus is None:
        return
    if context.provider.simulated:
        # Demo-model traffic, the simulator's included, is synthetic: never a training sample.
        return
    prompt_side = context.inspection.assessment
    if not fully_checked(prompt_side) or personal(prompt_side) or personal(answer_side):
        return
    start, end = context.focus
    prompt = context.prompt_text[start:end]
    if not prompt.strip() or swept(prompt, prompt_side):
        return
    if answer is not None and not (
        answer.strip() and fully_checked(answer_side) and not swept(answer, answer_side)
    ):
        # The answer goes in only when its personal data was looked for in full.
        answer = None
    task = asyncio.ensure_future(_take(context, outcome, prompt, answer, answer_side))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)


async def _take(
    context: Context,
    outcome: str,
    prompt: str,
    answer: str | None,
    answer_side: Assessment | None,
) -> None:
    application = context.application
    end_user_id = context.end_user_id
    if end_user_id is None:
        return
    try:
        data_key = await keys.data_key_for(application.organization_id, application.id, end_user_id)
        if data_key is None:
            return
        loop = asyncio.get_running_loop()
        plaintext = jsonio.dumps({"prompt": prompt, "answer": answer})
        bound = keys.sample_binding(application.organization_id, end_user_id, context.call_id)
        ciphertext = await loop.run_in_executor(_executor, keys.seal, data_key, plaintext, bound)
        del plaintext
        models = {
            result.detector: result.version
            for side in (context.inspection.assessment, answer_side)
            if side is not None
            for result in side.results
        }
        await emit(
            {
                "type": RECORD_TYPE,
                "id": str(uuid.uuid4()),
                "organization_id": str(application.organization_id),
                "application_id": str(application.id),
                "end_user_id": str(end_user_id),
                "call_id": str(context.call_id),
                "created_at": datetime.now(UTC).isoformat(),
                "ciphertext": ciphertext,
                "labels": {
                    "call_id": str(context.call_id),
                    "decision": outcome,
                    "answer": answer is not None,
                    "injection": _injection(context.inspection.assessment),
                    "models": models,
                },
            }
        )
    except Exception as exc:  # noqa: BLE001 - sampling may never fail a call
        # The type only: an exception message is no place for anything a sample held.
        logger.warning(
            "training sample not taken",
            extra={"call_id": str(context.call_id), "error": type(exc).__name__},
        )


async def drain(timeout_s: float = 10.0) -> None:
    """Let scheduled samples finish. At shutdown, and in tests."""
    if _tasks:
        await asyncio.wait(set(_tasks), timeout=timeout_s)
