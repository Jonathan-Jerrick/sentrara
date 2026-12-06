"""Running the detectors concurrently under a length-based budget, on a bounded pool
with admission instead of a queue, degrading rather than failing."""

from __future__ import annotations

import asyncio
import dataclasses
import math
import os
import time
import weakref
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.core.config import get_settings
from app.core.logging import get_logger
from app.ml import runtime
from app.modules.detect import models as model_detectors
from app.modules.detect import segments
from app.modules.detect.base import (
    Detector,
    Result,
    Scan,
    ScanContext,
    Side,
    Signal,
    Span,
    degraded,
)
from app.modules.detect.evasion import Evasion, Volume
from app.modules.detect.patterns import Patterns

logger = get_logger(__name__)

# Each finding's weight in the headline risk, by kind, else by family. A name,
# address or date of birth alone stays under the 0.35 flag line; an identifier does not.
WEIGHTS: dict[str, float] = {
    "secret": 1.0,
    "injection": 0.9,
    # Over the flag line, but a possible attack is not ranked with a likely one.
    "injection.possible": 0.45,
    "toxicity": 0.7,
    "pii": 0.45,
    "pii.name": 0.3,
    "pii.address": 0.3,
    "pii.dob": 0.3,
    "evasion": 0.4,
    # Off topic is a cost and a brand question, not a danger; policies act on it.
    "topic": 0.3,
    "volume": 0.3,
    "quality": 0.2,
}


def weight(signal: Signal) -> float:
    return WEIGHTS.get(signal.kind, WEIGHTS.get(signal.family, 0.1))


# Why a detector is missing that makes the call partially checked: it ran out of
# time, could not get a thread, or read only part of the text. A model that is
# not installed is a deployment's coverage, shown as such, not a per-call fact.
BUSY = "busy"
OVER_BUDGET = "budget exceeded"
TRUNCATED = "truncated"
PARTIAL_REASONS = frozenset({BUSY, OVER_BUDGET, TRUNCATED})
PARTIAL = "partially_checked"
NOT_NEEDED = "not needed"
# The finding for an injection check that did not read the newest customer turn
# whole: what "Stop prompt injection" refuses, asking the customer to shorten it.
NEWEST_UNCHECKED = f"{PARTIAL}.injection.newest"
# A model not run because the message was refused, unread, as too long to check.
NOT_READ = "refused unread"


# Past this many characters tier 0 leaves the event loop for a thread.
_INLINE_CHARS = 32_768


def budget_ms(text: str) -> float:
    """The tier-1 deadline for one side of a call, from its length.

    Tokens are estimated at four characters each: close enough for a deadline,
    and free, where counting them exactly would cost a tokenizer pass.
    """
    settings = get_settings()
    extra = max(0, math.ceil(len(text) / 4) - settings.tier1_budget_base_tokens)
    return min(
        settings.tier1_budget_cap_ms,
        settings.tier1_budget_ms + settings.tier1_budget_ms_per_token * extra,
    )


def cpu_limit() -> int:
    """CPUs this process may actually use: its CPU set and its cgroup quota,
    not the host's count, which in a container is every core of the machine."""
    # Linux only; elsewhere every core is usable.
    affinity = getattr(os, "sched_getaffinity", None)
    usable = len(affinity(0)) if affinity else (os.cpu_count() or 1)
    quota = None
    try:
        limit, period = Path("/sys/fs/cgroup/cpu.max").read_text().split()[:2]
        if limit != "max":
            quota = int(limit) / int(period)
    except (OSError, ValueError):
        try:
            limit_us = int(Path("/sys/fs/cgroup/cpu/cpu.cfs_quota_us").read_text())
            period_us = int(Path("/sys/fs/cgroup/cpu/cpu.cfs_period_us").read_text())
            if limit_us > 0:
                quota = limit_us / period_us
        except (OSError, ValueError):
            pass
    if quota is not None:
        # Rounded down: 1.5 CPUs gives one thread and leaves the rest to the
        # event loop, which has records to hand off.
        usable = min(usable, int(quota))
    return max(1, usable)


WORKERS = cpu_limit()
# Below the event loop, Redis and Postgres; above the background groundedness
# check, which runs after the answer has gone.
_executor = ThreadPoolExecutor(
    max_workers=WORKERS, thread_name_prefix="detector", initializer=runtime.lower_priority(10)
)


class _FairGate:
    """Hands out detector threads. A freed thread goes first to a waiting call that
    holds none, so a short message is not stuck behind a long one."""

    def __init__(self, slots: int) -> None:
        self.free = slots
        self.held: dict[object, int] = {}
        # Waiters in arrival order: (call, future).
        self.waiting: list[tuple[object, asyncio.Future[None]]] = []

    def _take(self, call: object) -> None:
        self.free -= 1
        self.held[call] = self.held.get(call, 0) + 1

    async def acquire(self, call: object, within: float) -> bool:
        if self.free > 0:
            self._take(call)
            return True
        if within <= 0:
            return False
        waiter: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        entry = (call, waiter)
        self.waiting.append(entry)
        try:
            await asyncio.wait_for(asyncio.shield(waiter), timeout=within)
            return True
        except TimeoutError:
            if waiter.done():
                # Granted as the wait ran out: the slot is ours, so use it.
                return True
            self.waiting.remove(entry)
            return False

    def release(self, call: object) -> None:
        self.free += 1
        left = self.held.get(call, 1) - 1
        if left:
            self.held[call] = left
        else:
            self.held.pop(call, None)
        if not self.waiting:
            return
        # A call holding nothing first; otherwise whoever waited longest.
        chosen = next(
            (entry for entry in self.waiting if not self.held.get(entry[0])), self.waiting[0]
        )
        self.waiting.remove(chosen)
        self._take(chosen[0])
        chosen[1].set_result(None)


# One gate per event loop.
_gates: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, _FairGate] = (
    weakref.WeakKeyDictionary()
)


def _gate(loop: asyncio.AbstractEventLoop) -> _FairGate:
    gate = _gates.get(loop)
    if gate is None:
        gate = _gates[loop] = _FairGate(WORKERS)
    return gate


def _registry() -> list[Detector]:
    """Every detector, in tier order.

    Built once per process. Instances hold caches — the topic vectors, for
    one — so rebuilding per request would recompute them every time.
    """
    return [
        Patterns(),
        Evasion(),
        Volume(),
        model_detectors.Injection(),
        model_detectors.Toxicity(),
        model_detectors.Entities(),
        model_detectors.TopicGuard(),
    ]


_DETECTORS: list[Detector] = _registry()


@dataclass(slots=True)
class Assessment:
    """Everything the detectors concluded about one side of one call."""

    side: Side
    results: list[Result] = field(default_factory=list)
    elapsed_ms: float = 0.0

    @property
    def signals(self) -> list[Signal]:
        return [signal for result in self.results for signal in result.signals]

    @property
    def spans(self) -> list[Span]:
        """Located matches from the model detectors, for redaction."""
        return [span for result in self.results for span in result.spans]

    @property
    def unavailable(self) -> list[str]:
        return [result.detector for result in self.results if result.degraded]

    @property
    def partial(self) -> list[str]:
        """Detectors that did not finish on this text: the call is partially checked."""
        return sorted(
            r.detector for r in self.results if r.degraded and r.reason in PARTIAL_REASONS
        )

    @property
    def coverage(self) -> float:
        """Share of detectors that looked, by count; ones no rule needed are left out."""
        counted = [result for result in self.results if not result.skipped]
        if not counted:
            return 1.0
        return sum(1 for result in counted if not result.degraded) / len(counted)

    @property
    def risk(self) -> float:
        """The worst thing found, weighted by family.

        A maximum rather than a mean. Averaging would let nine clean detectors
        bury one credential, and the credential is the entire point.
        """
        return max(
            (weight(signal) * signal.score for signal in self.signals),
            default=0.0,
        )

    def tally(self) -> dict[str, dict[str, int]]:
        """The shape policies read: `{"pii.email": {"prompt": 2}}`, plus
        `partially_checked.<detector>` for checks that did not finish."""
        # `.value`: orjson rejects str subclasses (StrEnum) as dict keys, and
        # fails only when the record is serialised, far from here.
        side = self.side.value
        by_kind: dict[str, dict[str, int]] = {}
        for result in self.results:
            for signal in result.signals:
                by_kind.setdefault(signal.kind, {}).setdefault(side, 0)
                by_kind[signal.kind][side] += signal.count
        # Counted like a finding, so a policy can match it and the preview can
        # replay it: `partially_checked.injection` on the prompt.
        for detector in self.partial:
            by_kind[f"{PARTIAL}.{detector}"] = {side: 1}
        if self.newest_unchecked:
            by_kind[NEWEST_UNCHECKED] = {side: 1}
        return by_kind

    @property
    def newest_unchecked(self) -> bool:
        """The injection check did not read the newest customer turn whole: out of
        time or thread before it finished, or the turn past its text budget."""
        return any(
            r.detector == model_detectors.Injection.name
            and r.degraded
            and r.reason in PARTIAL_REASONS
            and r.detail.get(model_detectors.NEWEST) != model_detectors.CHECKED
            for r in self.results
        )

    def detectors_json(self) -> dict[str, dict[str, Any]]:
        """Per-detector evidence, nested under the side so the two sides never collide."""
        return {self.side.value: {result.detector: result.as_json() for result in self.results}}


def _run_one(
    detector: Detector, text: str, where: Side, context: ScanContext | None = None
) -> Result:
    """Run a detector and time it. Converts any failure into degraded."""
    started = time.perf_counter()
    try:
        found = detector.scan(text, where, context)
        scan = found if isinstance(found, Scan) else Scan(signals=found)
        return Result(
            detector=detector.name,
            version=detector.version,
            tier=detector.tier,
            signals=scan.signals,
            latency_ms=(time.perf_counter() - started) * 1000,
            # Partly looked: what was found stands, and coverage says the rest.
            degraded=scan.partial is not None,
            reason=scan.partial,
            spans=scan.spans,
            detail=scan.detail,
            fresh=scan.fresh,
            pending=scan.pending,
            parts=scan.parts,
            sweep=scan.sweep,
        )
    except Exception as exc:
        # Never raises into the request. A detector that throws is a detector
        # that is down, and the call still has to be served.
        logger.exception("detector failed", extra={"detector": detector.name})
        result = degraded(detector, f"{type(exc).__name__}: {exc}")
        result.latency_ms = (time.perf_counter() - started) * 1000
        return result


async def assess(
    text: str,
    where: Side,
    *,
    budget: float | None = None,
    detectors: list[Detector] | None = None,
    context: ScanContext | None = None,
    skip: frozenset[str] = frozenset(),
    wait: bool = True,
) -> Assessment:
    """Scan one side of a call inside the budget (in ms; by default the one
    `budget_ms` gives this text). `skip` names tier-1 detectors no rule needs;
    with `wait` false the call never queues for its first thread."""
    started = time.perf_counter()
    _activity.last = time.monotonic()
    budget = budget_ms(text) if budget is None else budget
    pool = detectors if detectors is not None else _DETECTORS
    assessment = Assessment(side=where)

    if not text or not text.strip():
        return assessment

    # Tier 0 first, inline. Regex over a string is faster than the thread
    # hand-off would cost, and these must never be skipped: they are the ones
    # that catch a credential. A long text is the exception: its regexes take
    # about 100 ms at 256 KB, which on the event loop would stall every caller,
    # so they run on a thread and the loop still gets its turns.
    tier0 = [d for d in pool if d.tier == 0]
    if len(text) > _INLINE_CHARS:
        assessment.results.extend(
            await asyncio.to_thread(lambda: [_run_one(d, text, where, context) for d in tier0])
        )
    else:
        assessment.results.extend(_run_one(d, text, where, context) for d in tier0)

    # Only the detectors that read this side: one that would return at once
    # still needs a thread to say so, and threads are the scarce thing.
    tier1 = [d for d in pool if d.tier > 0 and where in getattr(d, "sides", (where,))]
    for detector in (d for d in tier1 if d.name in skip):
        assessment.results.append(
            Result(detector.name, detector.version, detector.tier, skipped=NOT_NEEDED)
        )
    tier1 = [d for d in tier1 if d.name not in skip]
    if not tier1:
        assessment.elapsed_ms = (time.perf_counter() - started) * 1000
        return assessment

    # Availability is checked before the budget is spent, so a detector whose
    # weights are missing is reported instantly instead of occupying a slot.
    ready: list[Detector] = []
    missing: list[Detector] = []
    for detector in tier1:
        (ready if detector.available() else missing).append(detector)

    for detector in missing:
        assessment.results.append(degraded(detector, "model not loaded"))

    if ready:
        deadline = started + budget / 1000
        newest = started + max(budget, get_settings().tier1_budget_cap_ms) / 1000
        context = dataclasses.replace(
            context or ScanContext(),
            deadline=deadline,
            newest_deadline=newest if where is Side.PROMPT else None,
            progress={},
        )
        call = object()
        if context.cache_scope:
            # Detectors that read the cache wait for it; the others start at once,
            # so the lookup never comes out of their budget.
            lookup = asyncio.ensure_future(
                segments.lookup(_segment_keys(ready, text, where, context))
            )

            base = context

            async def run(detector: Detector) -> Result:
                staged = dataclasses.replace(base, stage="acting")
                if hasattr(detector, "segments"):
                    staged = dataclasses.replace(staged, cached=await lookup)
                return await _admitted(detector, text, where, staged, deadline, call, wait)

            results = list(await asyncio.gather(*(run(d) for d in ready)))
            context = dataclasses.replace(base, cached=lookup.result())
        else:
            results = list(
                await asyncio.gather(
                    *(_admitted(d, text, where, context, deadline, call, wait) for d in ready)
                )
            )
        if any(r.pending for r in results) and time.perf_counter() < deadline:
            results = await _earlier(ready, results, text, where, context, deadline, call)
        for result in results:
            # The segments' text is not kept past the scan.
            result.parts = []
        assessment.results.extend(results)
        if context.cache_scope:
            await segments.store({k: v for r in results for k, v in r.fresh.items()})

    assessment.elapsed_ms = (time.perf_counter() - started) * 1000
    return assessment


async def oversized(text: str, where: Side, context: ScanContext | None = None) -> Assessment:
    """A newest turn longer than the injection check can read, where an enforcing
    rule refuses it: the patterns run (they are cheap, and catch a credential) and
    no model does. Reading a refused message's first windows cost two CPU-seconds
    each, and two such requests at a time pushed other callers past their budgets."""
    started = time.perf_counter()
    _activity.last = time.monotonic()
    assessment = Assessment(side=where)
    tier0 = [d for d in _DETECTORS if d.tier == 0]
    assessment.results.extend(
        await asyncio.to_thread(lambda: [_run_one(d, text, where, context) for d in tier0])
    )
    for detector in (d for d in _DETECTORS if d.tier > 0):
        if where not in getattr(detector, "sides", (where,)):
            continue
        if getattr(detector, "newest_first", False):
            assessment.results.append(
                Result(
                    detector.name,
                    detector.version,
                    detector.tier,
                    degraded=True,
                    reason=TRUNCATED,
                    detail={model_detectors.NEWEST: model_detectors.UNCHECKED, "windows": 0},
                )
            )
        else:
            assessment.results.append(
                Result(detector.name, detector.version, detector.tier, skipped=NOT_READ)
            )
    assessment.elapsed_ms = (time.perf_counter() - started) * 1000
    return assessment


async def _earlier(
    ready: list[Detector],
    results: list[Result],
    text: str,
    where: Side,
    context: ScanContext,
    deadline: float,
    call: object,
) -> list[Result]:
    """The earlier turns nobody has scored yet, in whatever time is left."""
    later = dataclasses.replace(
        context,
        stage="earlier",
        carried={r.detector: r.parts for r in results if r.pending},
    )
    waiting = [(i, d) for i, d in enumerate(ready) if results[i].pending]
    finished = await asyncio.gather(
        *(_admitted(d, text, where, later, deadline, call, False) for _, d in waiting)
    )
    for (index, _), result in zip(waiting, finished, strict=True):
        first = results[index]
        if result.degraded and result.reason == BUSY:
            # No thread left for history: the acting stage's answer stands.
            first.parts = []
            continue
        result.latency_ms += first.latency_ms
        result.fresh = {**first.fresh, **result.fresh}
        result.detail["windows"] = int(first.detail.get("windows") or 0) + int(
            result.detail.get("windows") or 0
        )
        result.detail["cached"] = first.detail.get("cached", 0)
        if result.degraded and result.reason == OVER_BUDGET:
            # Out of time on history only: the acting stage's answer stands.
            first.parts = []
            continue
        result.parts = []
        results[index] = result
    return results


def _segment_keys(
    detectors: list[Detector], text: str, where: Side, context: ScanContext
) -> list[str]:
    scope = context.cache_scope or ""
    keys: list[str] = []
    for detector in detectors:
        split = getattr(detector, "segments", None)
        if split is None:
            continue
        keys.extend(
            segments.key(scope, detector.version, segment)
            for _, segment, _ in split(text, where, context)
            if segment.strip()
        )
    return keys


async def _admitted(
    detector: Detector,
    text: str,
    where: Side,
    context: ScanContext | None,
    deadline: float,
    call: object,
    wait: bool = True,
) -> Result:
    """Run one detector if a thread is free before the deadline, and wait for it
    no longer than the deadline."""
    loop = asyncio.get_running_loop()
    gate = _gate(loop)
    asked = time.perf_counter()
    if (
        getattr(detector, "newest_first", False)
        and context is not None
        and context.newest_deadline is not None
        and context.stage != "earlier"
    ):
        # Waits for the newest turn as long as reading it takes, up to the cap:
        # whatever else runs out of time, this is the check that can refuse.
        deadline = max(deadline, context.newest_deadline)
    # Without `wait`, a call starts only on a thread that is free now; once it
    # holds one its other detectors may wait, behind any call holding none.
    within = deadline - time.perf_counter() if wait or gate.held.get(call) else 0
    if not await gate.acquire(call, within):
        return degraded(detector, BUSY)

    future = loop.run_in_executor(_executor, _run_one, detector, text, where, context)
    # Released when the thread finishes, not when the call stops waiting: an
    # abandoned run still occupies its CPU.
    future.add_done_callback(lambda _: gate.release(call))
    try:
        return await asyncio.wait_for(
            asyncio.shield(future), timeout=max(deadline - time.perf_counter(), 0.001)
        )
    except TimeoutError:
        logger.warning("detector exceeded the budget", extra={"detector": detector.name})
        late = _salvaged(detector, context) or degraded(detector, OVER_BUDGET)
        # The time it was given, not 0: "budget exceeded, 0 ms" read as never run.
        late.latency_ms = (time.perf_counter() - asked) * 1000
        return late


def _salvaged(detector: Detector, context: ScanContext | None) -> Result | None:
    """A segmented detector that ran out of time, with what it had read by then:
    an attack found in the newest turn still counts, and the record says whether
    that turn was read whole."""
    if not hasattr(detector, "combine") or context is None or context.progress is None:
        return None
    scan = segments.salvage(detector, context.progress.get(detector.name))  # type: ignore[arg-type]
    if scan is None:
        return None
    return Result(
        detector=detector.name,
        version=detector.version,
        tier=detector.tier,
        signals=scan.signals,
        degraded=True,
        reason=OVER_BUDGET,
        detail=scan.detail,
    )


def merge(*assessments: Assessment) -> dict[str, dict[str, int]]:
    """Combine the prompt and response tallies into one findings map."""
    combined: dict[str, dict[str, int]] = {}
    for assessment in assessments:
        for kind, places in assessment.tally().items():
            for side, count in places.items():
                combined.setdefault(kind, {}).setdefault(side, 0)
                combined[kind][side] += count
    return combined


# Realistic warm-up text, about 50 and 600 tokens: a one-word warm-up left the
# first real call's larger shapes unbuilt, and it went out partially checked.
_WARM_SHORT = (
    "Hello, I paid my EMI through UPI yesterday but the app still shows it as due. "
    "Can you check whether the payment reached you and when the status will update?"
)
_WARM_PARAGRAPH = (
    "My personal loan EMI is debited on the fifth of every month from my savings account. "
    "This month the debit failed because my salary was credited late, and I now see a bounce "
    "charge and a late payment fee on the statement. I would like to know whether either "
    "charge can be waived, whether this will be reported to the credit bureaus, and how I "
    "can move the EMI date to the tenth so that it falls after my salary. "
)
_WARM_LONG = _WARM_PARAGRAPH * 6
_WARM_DOCUMENT = (
    "Late payment fee: Rs 500 per missed EMI. Bounce charge: Rs 590 including GST. A failed "
    "debit is tried again after three working days. Changing the EMI date is free once. "
) * 4


async def warm_up(rounds: int = 2) -> None:
    """Run the real pipeline over realistic text on both sides, `rounds` times,
    with no deadline, before the gateway serves anything."""
    context = ScanContext(
        documents=(_WARM_DOCUMENT,),
        topics=("personal loans and EMIs",),
        topic_examples=("Why did my EMI bounce?",),
    )
    for _ in range(rounds):
        for text in (_WARM_SHORT, _WARM_LONG):
            history = f"{_WARM_SHORT}\n{text}"
            await assess(
                history,
                Side.PROMPT,
                budget=60_000,
                context=dataclasses.replace(context, focus=(len(_WARM_SHORT) + 1, len(history))),
            )
            await assess(text, Side.RESPONSE, budget=60_000, context=context)


# After this long with no call, one short pass through each model keeps the first
# call after a quiet spell fast (measured on a 400-token call: 124-152 ms added
# after 90-600 s idle, 60-82 ms warm; 71-107 ms with the tick).
IDLE_S = 60.0
_TICK_EVERY_S = 15.0


@dataclass(slots=True)
class _Activity:
    last: float = field(default_factory=time.monotonic)
    warmed: float = 0.0
    ticks: int = 0


_activity = _Activity()


async def keep_warm_tick() -> int:
    """One pass, a model at a time, each only on a pool that is entirely free.
    Gives up the moment a call arrives. Returns how many models it ran."""
    loop = asyncio.get_running_loop()
    gate = _gate(loop)
    ran = 0
    token = object()
    for key in runtime.status()["loaded"]:
        # Never ahead of a call: only a pool with every thread free and nobody waiting.
        if gate.free < WORKERS or gate.waiting or time.monotonic() - _activity.last < IDLE_S:
            break
        if not await gate.acquire(token, within=0):
            break
        try:
            await loop.run_in_executor(_executor, runtime.run_once, key, _WARM_SHORT)
            ran += 1
        finally:
            gate.release(token)
    if ran:
        _activity.warmed = time.monotonic()
        _activity.ticks += 1
    return ran


async def keep_warm() -> None:
    """Run by the gateway for its whole life."""
    while True:
        await asyncio.sleep(_TICK_EVERY_S)
        quiet_since = max(_activity.last, _activity.warmed)
        if time.monotonic() - quiet_since >= IDLE_S:
            try:
                await keep_warm_tick()
            except Exception:
                logger.exception("keep-warm tick failed")


def available() -> dict[str, bool]:
    """Which detectors can currently run. Read by `/ready` and the dashboard."""
    return {detector.name: detector.available() for detector in _DETECTORS}
