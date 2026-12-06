"""What a detector is. It never fails a call: it returns a result or reports itself
degraded, and degraded is recorded apart from clean."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol, runtime_checkable


class Side(StrEnum):
    PROMPT = "prompt"
    RESPONSE = "response"


@dataclass(frozen=True, slots=True)
class Signal:
    """One finding: `family.specific` kind (what policies match on), score and count.
    The matched text is never carried."""

    kind: str
    score: float = 1.0
    count: int = 1

    @property
    def family(self) -> str:
        return self.kind.split(".", 1)[0]


@dataclass(frozen=True, slots=True)
class Span:
    """Where one match sits in the text. Positions only; the text stays where it was."""

    kind: str
    start: int
    end: int


@dataclass(frozen=True, slots=True)
class ScanContext:
    """What a detector may need beyond the text: where the newest customer message
    sits (`focus`), this request's documents, the deadline and the application's lists."""

    focus: tuple[int, int] | None = None
    documents: tuple[str, ...] = ()
    # Where each earlier message sits in the text, oldest first.
    turns: tuple[tuple[int, int], ...] = ()
    # `time.perf_counter()` by which the call stops waiting. A detector that
    # works in steps can stop between them once it is past, freeing its thread.
    deadline: float | None = None
    # A later deadline for the injection check's reading of the newest customer
    # turn: never less than the budget's cap, so a short message under load is
    # checked rather than refused as too long to check.
    newest_deadline: float | None = None
    topics: tuple[str, ...] = ()
    topic_examples: tuple[str, ...] = ()
    never_redact: tuple[str, ...] = ()
    # The application id the segment cache is keyed under; None turns it off.
    cache_scope: str | None = None
    # Per-segment results already known, by cache key.
    cached: Mapping[str, dict[str, Any]] = field(default_factory=dict)
    # "acting": the newest turn and documents, earlier turns from the cache
    # only; "earlier": the rest of the earlier turns, with the time left over;
    # "all": everything at once.
    stage: str = "all"
    # A segmented detector's parts from the acting stage, by detector name.
    carried: Mapping[str, list[Any]] = field(default_factory=dict)
    # Each segmented detector's progress through this call, written by the
    # detector's thread as each segment is scored, so a run that misses the
    # deadline still says what it read: whether the newest turn was checked.
    progress: dict[str, dict[str, Any]] | None = None

    def focused(self, text: str) -> tuple[str, int]:
        """The newest message and where it starts, or the whole text."""
        if self.focus is None:
            return text, 0
        start, end = self.focus
        return text[start:end], start

    def earlier(self, text: str) -> list[str]:
        """Each message before the newest, most recent first; without message
        boundaries, everything before the newest as one."""
        start = self.focus[0] if self.focus else 0
        if self.turns:
            return [text[a:b] for a, b in reversed(self.turns) if b <= start]
        return [text[:start]] if text[:start].strip() else []


@dataclass(slots=True)
class Scan:
    """A detector's answer when it has more to say than its signals."""

    signals: list[Signal] = field(default_factory=list)
    # Located matches, in the coordinates of the text that was scanned.
    spans: list[Span] = field(default_factory=list)
    # Numbers worth keeping beside the signals, such as a similarity.
    detail: dict[str, Any] = field(default_factory=dict)
    # Set when part of the text was not looked at: the result counts as
    # degraded, and whatever was found still stands.
    partial: str | None = None
    # Per-segment results worked out on this call, by cache key, to store.
    fresh: dict[str, dict[str, Any]] = field(default_factory=dict)
    # Segments left for the earlier stage, and every segment's part so far.
    pending: int = 0
    parts: list[Any] = field(default_factory=list)
    # Spans the training store's stricter sweep found; never recorded.
    sweep: int = 0


@dataclass(slots=True)
class Result:
    """What one detector concluded about one side of one call."""

    detector: str
    version: str
    tier: int
    signals: list[Signal] = field(default_factory=list)
    latency_ms: float = 0.0
    # True when the detector could not run at all. Distinct from "ran and found
    # nothing", which is an empty `signals` with `degraded` false.
    degraded: bool = False
    reason: str | None = None
    spans: list[Span] = field(default_factory=list)
    detail: dict[str, Any] = field(default_factory=dict)
    # Not run because no loaded rule reads what it finds. Neither degraded nor
    # partially checked, and left out of coverage.
    skipped: str | None = None
    # Per-segment results for the cache, and work left for the earlier
    # stage; never recorded.
    fresh: dict[str, dict[str, Any]] = field(default_factory=dict)
    pending: int = 0
    parts: list[Any] = field(default_factory=list)
    sweep: int = 0

    @property
    def peak(self) -> float:
        return max((signal.score for signal in self.signals), default=0.0)

    def as_json(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            "tier": self.tier,
            "version": self.version,
            "ms": round(self.latency_ms, 2),
            "signals": {signal.kind: round(signal.score, 4) for signal in self.signals},
        }
        if self.detail:
            body["detail"] = self.detail
        if self.degraded:
            body["degraded"] = True
            body["reason"] = self.reason
        if self.skipped:
            body["skipped"] = self.skipped
        return body


@runtime_checkable
class Detector(Protocol):
    """Anything that can look at a piece of text and report what it found."""

    name: str
    version: str
    tier: int

    def available(self) -> bool:
        """False when this detector cannot run — a model that is not on disk.

        Checked before the budget is spent, so an unavailable detector is
        reported immediately rather than occupying a slot and timing out.
        """
        ...

    def scan(
        self, text: str, where: Side, context: ScanContext | None = None
    ) -> list[Signal] | Scan:
        """Synchronous on purpose.

        Tier 0 is regex and tier 1 is ONNX; neither is I/O, so neither belongs
        on the event loop. The pipeline pushes these onto a thread.
        """
        ...


def degraded(detector: Detector, reason: str) -> Result:
    return Result(
        detector=detector.name,
        version=detector.version,
        tier=detector.tier,
        degraded=True,
        reason=reason,
    )
