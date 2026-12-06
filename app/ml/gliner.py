"""GLiNER's pre- and post-processing, in numpy, for `knowledgator/gliner-pii-edge-v1.0`.

The `gliner` package needs torch to run, and the image ships no torch. What the
ONNX graph needs around it is small, and is ported here from gliner 0.2.30 for
the one configuration this model uses: whitespace word splitting, the
uni-encoder prompt, first-subtoken word mask, and token-level span decoding.
`tests/fixtures/eval/gliner_edge_parity.json` holds the reference library's
exact graph inputs and spans, and the test holds this port to them.

The prompt is every label preceded by `<<ENT>>`, then `<<SEP>>`, then the
words; the tokenizer is run on that word list as pre-split words. The graph
returns, per word and label, logits for start, end and inside. A span runs from
a word whose start clears the threshold to one whose end does, every word in
between clearing inside, and scores the lowest of those. Overlaps go to the
higher score.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from itertools import islice
from typing import Any

import numpy as np

ENT_TOKEN = "<<ENT>>"
SEP_TOKEN = "<<SEP>>"
# GLiNER's `max_len`: words beyond this are not seen.
MAX_WORDS = 2048

_WORDS = re.compile(r"\w+(?:[-_]\w+)*|\S")


@dataclass(frozen=True, slots=True)
class Entity:
    start: int
    end: int
    label: str
    score: float


def words(text: str, most: int = MAX_WORDS) -> list[tuple[str, int, int]]:
    """GLiNER's whitespace splitter: words, and every other non-space character alone.
    Stops at `most`, so text past them is never split, let alone tokenized."""
    return [(m.group(), m.start(), m.end()) for m in islice(_WORDS.finditer(text), most)]


def fit(
    tokenizer: Any, located: list[tuple[str, int, int]], labels: tuple[str, ...], limit: int
) -> tuple[list[tuple[str, int, int]], bool]:
    """The leading words whose tokens fit `limit`, and whether any were dropped.
    Words are capped by count, but one word can be thousands of tokens: 2,000
    characters of a script tokenized three pieces to a character came to 6,000
    tokens, and attention over that took the gateway past 2 GB."""
    cut = False
    while located:
        total = len(feed(tokenizer, [w for w, _, _ in located], labels)["input_ids"][0])
        if total <= limit:
            break
        cut = True
        # Shrink in proportion, but by at least one word, and keep a short first
        # word even when the next is the one that is too long.
        keep = min(len(located) - 1, len(located) * limit // total)
        located = located[: max(keep, 1) if len(located) > 1 else 0]
    return located, cut


def feed(tokenizer: Any, split: list[str], labels: tuple[str, ...]) -> dict[str, np.ndarray]:
    """The four graph inputs, exactly as gliner builds them."""
    prompt: list[str] = []
    for label in labels:
        prompt += [ENT_TOKEN, label]
    prompt.append(SEP_TOKEN)
    encoded = tokenizer.encode([*prompt, *split], is_pretokenized=True)

    mask: list[int] = []
    previous: int | None = None
    for word in encoded.word_ids:
        if word is None or word < len(prompt) or word == previous:
            mask.append(0)
        else:
            mask.append(word - len(prompt) + 1)
        previous = word

    return {
        "input_ids": np.array([encoded.ids], dtype=np.int64),
        "attention_mask": np.array([encoded.attention_mask], dtype=np.int64),
        "words_mask": np.array([mask], dtype=np.int64),
        "text_lengths": np.array([[len(split)]], dtype=np.int64),
    }


def _sigmoid(x: np.ndarray) -> np.ndarray:
    result: np.ndarray = 1.0 / (1.0 + np.exp(-x))
    return result


def decode(
    logits: np.ndarray,
    located: list[tuple[str, int, int]],
    labels: tuple[str, ...],
    threshold: float,
) -> list[Entity]:
    """Token-level decoding: start, end and inside, then greedy non-overlap."""
    count = len(located)
    scores = _sigmoid(np.asarray(logits, dtype=np.float64)[0, :count])
    start, end, inside = scores[..., 0], scores[..., 1], scores[..., 2]

    candidates: list[tuple[int, int, int, float]] = []
    ends = list(zip(*np.nonzero(end > threshold), strict=True))
    for first, label in zip(*np.nonzero(start > threshold), strict=True):
        for last, other in ends:
            if last < first or other != label:
                continue
            span_inside = inside[first : last + 1, label]
            if (span_inside < threshold).any():
                continue
            score = min(
                float(span_inside.min()), float(start[first, label]), float(end[last, label])
            )
            candidates.append((int(first), int(last), int(label), score))

    # Highest score first; a stable sort keeps gliner's order among equals.
    kept: list[tuple[int, int, int, float]] = []
    for first, last, label, score in sorted(candidates, key=lambda c: -c[3]):
        if all(first > other[1] or other[0] > last for other in kept):
            kept.append((first, last, label, score))
    kept.sort(key=lambda c: c[0])
    return [
        Entity(located[first][1], located[last][2], labels[label], score)
        for first, last, label, score in kept
    ]


def predict(
    model: Any,
    text: str,
    labels: tuple[str, ...],
    *,
    threshold: float,
    located: list[tuple[str, int, int]] | None = None,
) -> list[Entity]:
    """Entities in `text`, as character spans. `model` is a loaded runtime model;
    `located` the words already split, when the caller limited them."""
    located = words(text) if located is None else located
    if not located:
        return []
    inputs = feed(model.tokenizer, [w for w, _, _ in located], labels)
    logits = model.session.run(None, inputs)[0]
    return decode(logits, located, labels, threshold)
