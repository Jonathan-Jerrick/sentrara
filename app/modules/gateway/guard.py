"""Enforcing policy on a streamed answer, a window at a time.

Text is held back until a sentence has ended or about `window` characters have
arrived, scanned, and only then released, with any matches inside it replaced. A block ends the
stream there: one last chunk carries the customer message and
`finish_reason: "content_filter"`, and what was already released stays.

The tail of each window is kept back for the next one, so a card number split
across two chunks is still seen whole before any of it goes out. The cost is
latency to the first token: nothing is released until a window has filled or
the answer has ended.

Only tier-0 detectors run per window. They are what redaction acts on and they
cost microseconds; the model detectors still run over the whole answer for the
record once the stream is done.
"""

from __future__ import annotations

import time
from collections.abc import AsyncGenerator, Callable
from contextlib import aclosing
from dataclasses import dataclass, field
from typing import Any

from app.core import jsonio
from app.core.logging import get_logger
from app.modules.detect import redact
from app.modules.detect.base import Span

logger = get_logger(__name__)

# Kept back from every release so a match that straddles two windows is seen
# whole. Longer than any pattern that can be redacted other than a JWT.
OVERLAP = 64

_SENTENCE_ENDS = (". ", "! ", "? ", "\n")
_BOUNDARIES = (*_SENTENCE_ENDS, " ")
# A finished sentence goes out without waiting for the window to fill, if it
# is at least this long. None of the redactable shapes can span a sentence end.
_MIN_SENTENCE = 24


@dataclass(slots=True)
class WindowVerdict:
    block: bool = False
    message: str | None = None
    redact: list[Span] = field(default_factory=list)


Judge = Callable[[str], WindowVerdict]


def _cut(text: str, limit: int, boundaries: tuple[str, ...] = _BOUNDARIES) -> int:
    """The latest boundary at or before `limit`, preferring sentence ends."""
    if limit <= 0:
        return 0
    head = text[:limit]
    for boundary in boundaries:
        at = head.rfind(boundary)
        if at > 0:
            return at + len(boundary)
    return 0


class StreamGuard:
    """Wraps the upstream frame generator; yields what the customer may see."""

    def __init__(self, source: AsyncGenerator[bytes, None], *, window: int, judge: Judge) -> None:
        self._source = source
        self._window = window
        self._judge = judge
        self._held = ""
        self._template: dict[str, Any] | None = None
        self.redactions = 0
        self.blocked = False
        self.message: str | None = None
        # What the customer was shown, and how the answer ended: a retry of
        # this call is answered with exactly that.
        self.shown: list[str] = []
        self.finish_reason: str | None = None
        self.started = time.perf_counter()
        # When the first text reached the customer, for measuring what the
        # hold-back adds to time-to-first-token.
        self.first_text_ms: float | None = None

    def _frame(self, delta: dict[str, Any], finish: str | None = None) -> bytes:
        base = self._template or {}
        chunk = {
            "id": base.get("id", "chatcmpl-sentrara"),
            "object": "chat.completion.chunk",
            "created": base.get("created", int(time.time())),
            "model": base.get("model", ""),
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
        }
        return b"data: " + jsonio.dumps(chunk) + b"\n\n"

    def _ready(self) -> int | None:
        """Where to cut now, or None to keep holding."""
        text = self._held
        # Release once a window has filled, keeping the overlap back, so what
        # is held never exceeds one window (and never less than twice the
        # overlap, or a small window would never release anything).
        if len(text) >= max(self._window, 2 * OVERLAP):
            return _cut(text, len(text) - OVERLAP)
        sentence = _cut(text, len(text), _SENTENCE_ENDS)
        return sentence if sentence >= _MIN_SENTENCE else None

    def _release(self, *, final: bool, cut: int | None = None) -> list[bytes]:
        text = self._held
        if not text:
            return []
        verdict = self._judge(text)
        if verdict.block:
            self.blocked = True
            self.message = verdict.message or "This answer can't be shown."
            self._held = ""
            return [
                self._frame({"content": self.message}, "content_filter"),
                b"data: [DONE]\n\n",
            ]

        if final:
            cut = len(text)
        elif cut is None:
            cut = _cut(text, len(text) - OVERLAP)
        # Never split a match between what goes now and what waits.
        moved = True
        while moved:
            moved = False
            for span in verdict.redact:
                if span.start < cut < span.end:
                    cut, moved = span.start, True
        if cut <= 0:
            return []

        released, count = redact.apply(text[:cut], [s for s in verdict.redact if s.end <= cut])
        self.redactions += count
        self._held = text[cut:]
        if not released:
            return []
        if self.first_text_ms is None:
            self.first_text_ms = (time.perf_counter() - self.started) * 1000
        self.shown.append(released)
        return [self._frame({"content": released})]

    async def run(self) -> AsyncGenerator[bytes, None]:
        async with aclosing(self._source) as source:
            async for frame in source:
                if self.blocked:
                    # Read to the end so usage still arrives and the call is
                    # billed and recorded accurately; send nothing more.
                    continue
                for out in self._handle(frame):
                    yield out

    def _handle(self, frame: bytes) -> list[bytes]:
        line = frame.decode(errors="replace").strip()
        if not line.startswith("data:"):
            return [frame]
        data = line[5:].strip()
        if data == "[DONE]":
            return [*self._release(final=True), frame] if not self.blocked else []

        try:
            chunk = jsonio.loads(data)
        except jsonio.JSONDecodeError:
            return [frame]
        choices = chunk.get("choices") or []
        if not choices:
            # The usage chunk, after the finish.
            return [frame]
        if self._template is None:
            self._template = chunk

        choice = choices[0]
        delta = dict(choice.get("delta") or {})
        content = delta.pop("content", None)
        finish = choice.get("finish_reason")
        out: list[bytes] = []

        if delta:
            # A role or tool-call delta goes out at once, without the text.
            out.append(self._frame(delta))
        if content:
            self._held += content
            if (cut := self._ready()) is not None:
                out.extend(self._release(final=False, cut=cut))
        if finish and not self.blocked:
            out.extend(self._release(final=True))
            if not self.blocked:
                self.finish_reason = finish
                out.append(self._frame({}, finish))
        return out

    def answer(self, usage: dict[str, int]) -> dict[str, Any]:
        """The streamed answer as one completion, as it reached the customer."""
        base = self._template or {}
        return {
            "id": base.get("id", "chatcmpl-sentrara"),
            "object": "chat.completion",
            "created": base.get("created", int(time.time())),
            "model": base.get("model", ""),
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": "".join(self.shown)},
                    "finish_reason": self.finish_reason,
                }
            ],
            "usage": usage,
        }
