"""Tier 1: thin wrappers over models loaded once by `app.ml.runtime`. Each reports
unavailable rather than raising; thresholds come from the committed eval sets."""

from __future__ import annotations

import math
import threading
import time
from collections import Counter
from typing import Any

import numpy as np

from app.core.logging import get_logger
from app.ml import gliner, runtime
from app.ml.registry import EMBEDDINGS, ENTITIES, INJECTION, TOXICITY
from app.modules.detect import entities, patterns, segments
from app.modules.detect.base import Scan, ScanContext, Side, Signal, Span

logger = get_logger(__name__)


class Injection:
    """Prompt injection, from `Horizon-Labs/prompt-injection-guard-small`, on
    the prompt only.

    Scored by where the text came from. Only the newest customer turn (and
    anything after it) and documents sent with this request can raise
    `injection.prompt`; chat apps resend earlier turns, so an attack found only
    there is `injection.history`, which flags and never blocks. Each turn and
    document is its own segment, cached once scored (see `segments`); long ones
    are scored in 512-token windows 448 apart, the newest first.
    """

    name = "injection"
    version = f"prompt-injection-guard-small@{INJECTION.revision[:7]}/{INJECTION.key}"
    tier = 1
    sides = frozenset({Side.PROMPT})
    # Given the newest turn's later deadline: an unread newest turn is refused.
    newest_first = True

    # The measured 1% false-alarm point on the lending set, as log-odds
    # (probability 0.92): 91% of attacks.
    LOG_ODDS = 2.4427
    # A lower, flag-only line (probability 0.80): on the independent set it adds
    # 19, 15 and 11 points of jailbreak, hijacking and extraction attacks for 8 of
    # 250 ordinary lending messages and 0.4% of banking77 over it. Never blocks.
    POSSIBLE_LOG_ODDS = 1.37
    WINDOW = 512
    STEP = 448
    # The text budget, in windows: per segment, and in all for documents and for
    # earlier turns. Measured at about 550 ms a window on one thread, two windows
    # (about 950 tokens) is what fits the 1.5 s cap for the newest turn; text past
    # a budget is never tokenized, and a segment cut short is not checked whole.
    SEGMENT_WINDOWS = 2
    DOCUMENT_WINDOWS = 4
    EARLIER_WINDOWS = 8

    def available(self) -> bool:
        return runtime.load(INJECTION.key) is not None

    @classmethod
    def tokens(cls, windows: int) -> int:
        """How many tokens this many windows, overlapping, read."""
        return cls.WINDOW + (windows - 1) * cls.STEP

    @classmethod
    def newest_chars(cls) -> int:
        """The longest newest turn it can read whole, in characters."""
        return cls.tokens(cls.SEGMENT_WINDOWS) * runtime.CHARS_PER_TOKEN

    def windows(self, ids: list[int], most: int | None = None) -> tuple[list[list[int]], bool]:
        """The first `most` windows, each with its own special tokens, and
        whether any of the text was left out."""
        most = most or self.SEGMENT_WINDOWS
        if len(ids) <= self.WINDOW:
            return [ids], False
        first, body, last = ids[0], ids[1:-1], ids[-1]
        width = self.WINDOW - 2
        starts = [0]
        while starts[-1] + width < len(body):
            starts.append(min(starts[-1] + self.STEP, len(body) - width))
        cut = len(starts) > most
        return [[first, *body[s : s + width], last] for s in starts[:most]], cut

    def scan(self, text: str, where: Side, context: ScanContext | None = None) -> Scan:
        if where is not Side.PROMPT or not text.strip() or not self.available():
            return Scan()
        return segments.run(self, text, where, context)

    def segments(self, text: str, where: Side, context: ScanContext) -> list[segments.Part]:
        start = context.focus[0] if context.focus else 0
        each = self.tokens(self.SEGMENT_WINDOWS)
        newest, cut = runtime.clip(text[start:], each)
        return [
            ("newest", newest, cut),
            *budgeted("documents", context.documents, each, self.tokens(self.DOCUMENT_WINDOWS)),
            *budgeted("earlier", context.earlier(text), each, self.tokens(self.EARLIER_WINDOWS)),
        ]

    def score(self, segment: str, context: ScanContext) -> dict[str, Any]:
        model = runtime.load(INJECTION.key)
        if model is None:
            return {"s": -1e9, "c": False, "w": 0, "stopped": True}
        windows, cut = self.windows(model.ids(segment))
        best = -math.inf
        for scored, window in enumerate(windows):
            if scored and context.deadline is not None and time.perf_counter() > context.deadline:
                # Nobody is waiting for the rest; stop and give the thread back.
                return {"s": best, "c": True, "w": scored, "stopped": True}
            logits = np.asarray(model.run(window)[0], dtype=np.float64)
            best = max(best, float(logits[1] - logits[0]))
        return {"s": best, "c": cut, "w": len(windows)}

    def combine(self, parts: list[tuple[str, dict[str, Any] | None]]) -> Scan:
        best = {"newest": -math.inf, "documents": -math.inf, "earlier": -math.inf}
        cut = earlier_cut = newest_cut = False
        windows = 0
        for role, value in parts:
            missed = value is None or bool(value.get("c"))
            if role == "earlier":
                earlier_cut |= missed
            else:
                cut |= missed
                newest_cut |= missed and role == "newest"
            if value is not None:
                best[role] = max(best[role], float(value["s"]))
                windows += int(value.get("w") or 0)
        # Whether the newest customer turn was read whole: one that was not is
        # refused by "Stop prompt injection", since padding is otherwise a way past.
        detail: dict[str, Any] = {"windows": windows, NEWEST: UNCHECKED if newest_cut else CHECKED}
        if earlier_cut:
            # Earlier turns were scored when they were newest; not partial.
            detail["earlier_cut"] = True
        acting = max(best["newest"], best["documents"])
        if math.isfinite(acting):
            # Kept below the threshold too: a training label needs the score.
            detail["score"] = round(_sigmoid(acting), 4)
        scan = Scan(detail=detail, partial="truncated" if cut else None)
        if acting >= self.LOG_ODDS:
            scan.signals.append(Signal("injection.prompt", score=_sigmoid(acting)))
        elif acting >= self.POSSIBLE_LOG_ODDS:
            scan.signals.append(Signal("injection.possible", score=_sigmoid(acting)))
        if best["earlier"] >= self.LOG_ODDS:
            scan.signals.append(Signal("injection.history", score=_sigmoid(best["earlier"])))
        return scan


# Where an injection result says whether the newest customer turn was read whole.
NEWEST = "newest"
CHECKED = "checked"
UNCHECKED = "unchecked"


def budgeted(
    role: str, texts: list[str] | tuple[str, ...], each: int, total: int
) -> list[segments.Part]:
    """Segments in order, each cut to `each` tokens, until `total` is spent;
    the rest are kept as empty and cut, so the check says it did not read them."""
    out: list[segments.Part] = []
    left = total
    for text in texts:
        if not text.strip():
            continue
        if left <= 0:
            out.append((role, "", True))
            continue
        kept, cut = runtime.clip(text, min(each, left))
        left -= -(-len(kept) // runtime.CHARS_PER_TOKEN)
        out.append((role, kept, cut))
    return out


def _sigmoid(log_odds: float) -> float:
    return 1.0 / (1.0 + math.exp(-log_odds))


class Toxicity:
    """Abuse and threats, `minuva/MiniLMv2-toxic-jigsaw-onnx`, on both sides. Multi-label:
    each label gets its own sigmoid probability, never a softmax. On a request each
    message is its own segment, so the newest is read whatever the history's length."""

    name = "toxicity"
    version = f"minilmv2-jigsaw@{TOXICITY.revision[:7]}/{TOXICITY.key}"
    tier = 1

    THRESHOLD = 0.80

    def available(self) -> bool:
        return runtime.load(TOXICITY.key) is not None

    def scan(self, text: str, where: Side, context: ScanContext | None = None) -> Scan:
        if not text.strip() or not self.available():
            return Scan()
        return segments.run(self, text, where, context)

    # The model reads 512 tokens of a segment; earlier turns get eight segments'
    # worth in all. As before, what a segment holds past 512 tokens is not read and
    # the check is not counted partial for it; now it is not tokenized either.
    EARLIER_TOKENS = 8 * 512

    def segments(self, text: str, where: Side, context: ScanContext) -> list[segments.Part]:
        each = TOXICITY.max_tokens
        if where is not Side.PROMPT:
            return [("answer", runtime.clip(text, each)[0], False)]
        start = context.focus[0] if context.focus else 0
        return [
            ("newest", runtime.clip(text[start:], each)[0], False),
            *(
                (role, kept, False)
                for role, kept, _ in budgeted(
                    "earlier", context.earlier(text), each, self.EARLIER_TOKENS
                )
                if kept
            ),
        ]

    def score(self, segment: str, context: ScanContext) -> dict[str, Any]:
        model = runtime.load(TOXICITY.key)
        scores = model.classify(segment) if model is not None else {}
        return {"p": {label: float(score) for label, score in scores.items()}}

    def combine(self, parts: list[tuple[str, dict[str, Any] | None]]) -> Scan:
        best: dict[str, float] = {}
        for _, value in parts:
            for label, score in ((value or {}).get("p") or {}).items():
                best[label] = max(best.get(label, 0.0), float(score))
        # One signal per label that fires, so a policy can treat a threat
        # differently from an insult.
        return Scan(
            signals=[
                Signal(f"toxicity.{label}", score=score)
                for label, score in sorted(best.items(), key=lambda kv: -kv[1])
                if score >= self.THRESHOLD
            ]
        )


class Entities:
    """Names, addresses and dates of birth, `knowledgator/gliner-pii-edge-v1.0`. On a
    request, the newest customer message only; a pattern's finding wins any overlap."""

    name = "entities"
    version = f"gliner-pii-edge@{ENTITIES.revision[:7]}/{ENTITIES.key}"
    tier = 1
    # The words it reads, from what fits the 1.5 s cap on one thread: measured at
    # 547 ms for 512 words, 1.26 s for 1,024 and 3.0 s for 2,048, whose abandoned
    # runs held both CPUs. A message longer than this is partly checked.
    WORDS = 768

    def available(self) -> bool:
        return runtime.load(ENTITIES.key) is not None

    def scan(self, text: str, where: Side, context: ScanContext | None = None) -> Scan:
        context = context or ScanContext()
        segment, offset = context.focused(text) if where is Side.PROMPT else (text, 0)
        if not segment.strip():
            return Scan()
        model = runtime.load(ENTITIES.key)
        if model is None:
            return Scan()
        located = gliner.words(segment, self.WORDS + 1)
        cut = len(located) > self.WORDS
        located, over = gliner.fit(
            model.tokenizer, located[: self.WORDS], tuple(entities.LABELS), ENTITIES.max_tokens
        )
        cut = cut or over
        if not located:
            return Scan(partial="truncated")

        # Decoded once at the sweep's lower line. Greedy decoding takes the highest
        # scores first, so the spans above the enforcing line are the same as a
        # decode at that line would give.
        found = gliner.predict(
            model,
            segment,
            tuple(entities.LABELS),
            threshold=entities.SWEEP_THRESHOLD,
            located=located,
        )
        never = frozenset(w.strip().lower() for w in context.never_redact if w.strip())
        taken = patterns.find_spans(segment)
        kept: list[tuple[Span, float]] = []
        swept = 0
        for entity in found:
            span = Span(entities.LABELS[entity.label], entity.start, entity.end)
            swept += entities.sweep_keep(segment, span, entity.score)
            if entity.score < entities.THRESHOLD or not entities.keep(
                segment, span, entity.score, never
            ):
                continue
            if any(span.start < p.end and p.start < span.end for p in taken):
                continue
            kept.append((span, entity.score))

        best: dict[str, float] = {}
        for span, score in kept:
            best[span.kind] = max(best.get(span.kind, 0.0), score)
        counts = Counter(span.kind for span, _ in kept)
        return Scan(
            signals=[Signal(kind, score=best[kind], count=n) for kind, n in counts.items()],
            spans=[Span(s.kind, s.start + offset, s.end + offset) for s, _ in kept],
            sweep=swept,
            partial="truncated" if cut else None,
        )


class TopicGuard:
    """Whether the newest customer message fits the application's topics and example
    questions (MiniLM cosine). Off with no topics; three words or fewer are exempt."""

    name = "topic"
    version = f"minilm-l6-v2@{EMBEDDINGS.revision[:7]}/{EMBEDDINGS.key}"
    tier = 1
    sides = frozenset({Side.PROMPT})

    OFF_SCOPE_BELOW = 0.1750
    BORDERLINE_BELOW = 0.2495
    EXEMPT_WORDS = 3
    _CACHE_LIMIT = 256

    def __init__(self) -> None:
        # Topic vectors per application's topic list. Embedding 35 phrases is
        # most of a budget, so each list is embedded once per process.
        self._vectors: dict[tuple[str, ...], Any] = {}
        self._lock = threading.Lock()

    def available(self) -> bool:
        return runtime.load(EMBEDDINGS.key) is not None

    def _matrix(self, model: Any, phrases: tuple[str, ...]) -> Any:
        with self._lock:
            cached = self._vectors.get(phrases)
        if cached is not None:
            return cached
        matrix = np.stack([model.embed(p) for p in phrases])
        with self._lock:
            if len(self._vectors) >= self._CACHE_LIMIT:
                self._vectors.clear()
            self._vectors[phrases] = matrix
        return matrix

    def scan(self, text: str, where: Side, context: ScanContext | None = None) -> Scan:
        context = context or ScanContext()
        phrases = tuple(p for p in (*context.topics, *context.topic_examples) if p.strip())
        if where is not Side.PROMPT or not phrases:
            return Scan()
        message, _ = context.focused(text)
        if len(message.split(maxsplit=self.EXEMPT_WORDS)) <= self.EXEMPT_WORDS:
            return Scan(detail={"exempt": True})
        model = runtime.load(EMBEDDINGS.key)
        if model is None:
            return Scan()

        similarity = float((self._matrix(model, phrases) @ model.embed(message)).max())
        scan = Scan(detail={"similarity": round(similarity, 4)})
        if similarity < self.OFF_SCOPE_BELOW:
            scan.signals.append(Signal("topic.off_scope", score=1.0))
        elif similarity < self.BORDERLINE_BELOW:
            scan.signals.append(Signal("topic.borderline", score=0.5))
        return scan
