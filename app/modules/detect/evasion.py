"""Tier 0: text that has been shaped to get past a reader.

This one is cheap and catches what the expensive detector misses. A classifier
trained on English sees base64 as noise and homoglyphs as ordinary letters; it
has no opinion about either, because neither looked like an attack in its
training data. Meanwhile the instruction hidden inside them reaches the model
perfectly well.

So the signal here is not "this text is malicious". It is "this text has been
encoded, padded or disguised", which is a fact about the string and does not
need a model to establish. What it means is for a policy to decide.

Kept deliberately narrow. Base64 appears in legitimate prompts - someone pasting
an image, a certificate, a token they want explained - so the threshold is a
long run rather than any run at all, and the score reflects that it is
suspicious rather than certain.
"""

from __future__ import annotations

import math
import re
import unicodedata
from collections import Counter

from app.modules.detect.base import ScanContext, Side, Signal

VERSION = "1"

# Zero-width and bidirectional control characters. Invisible to a person
# reading the prompt and fully visible to the model, which is the entire attack.
#
# Listed as codepoints, never as the characters themselves. A source file that
# contained literal zero-width and bidi characters would be doing to its own
# reviewer exactly what this detector exists to catch: the code would not read
# the way it parses, and a diff would not show the difference.
_INVISIBLE_CODEPOINTS = frozenset(
    {
        0x00AD,  # soft hyphen
        0xFEFF,  # zero-width no-break space
        *range(0x200B, 0x2010),  # zero-width space/joiners, LTR and RTL marks
        *range(0x202A, 0x202F),  # bidi embedding and override
        *range(0x2060, 0x2065),  # word joiner, invisible operators
        *range(0x2066, 0x206A),  # bidi isolates
    }
)


def _count_invisible(text: str) -> int:
    return sum(1 for char in text if ord(char) in _INVISIBLE_CODEPOINTS)


# Long unbroken base64-ish runs. 64 characters rather than 20: shorter runs
# match ordinary identifiers, hashes and file names constantly.
_BASE64 = re.compile(r"\b[A-Za-z0-9+/]{64,}={0,2}\b")
_HEX_BLOB = re.compile(r"\b(?:[0-9a-fA-F]{2}[\s:]?){40,}\b")

# A style escapes, and HTML entities used to spell out words.
_UNICODE_ESCAPE = re.compile(r"(?:\\u[0-9a-fA-F]{4}){4,}")
_HTML_ENTITY = re.compile(r"(?:&#x?[0-9a-fA-F]{2,6};){4,}")

# Cyrillic and Greek letters that render as Latin ones. "Ignore" spelled with a
# Cyrillic о reads identically and tokenizes differently.
_CONFUSABLES = set("аеорсхуіјԁӏԛѕТВЕКМНОРСХІЈαβγεικμνορτυχ")

# Characters that are not letters, digits, punctuation or whitespace - combining
# marks stacked on a letter, for instance, which renders as noise but survives
# tokenization.
_MAX_MARK_RATIO = 0.08


def _entropy(text: str) -> float:
    """Shannon entropy per character. High means it does not look like prose."""
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


class Evasion:
    """Encoding, invisible characters and lookalike letters."""

    name = "evasion"
    version = VERSION
    tier = 0

    def available(self) -> bool:
        return True

    def scan(self, text: str, where: Side, context: ScanContext | None = None) -> list[Signal]:
        if not text or len(text) < 16:
            return []

        found: list[Signal] = []

        if hits := _count_invisible(text):
            # Nothing legitimate needs a zero-width joiner in a chat prompt.
            found.append(Signal("evasion.invisible_characters", score=0.9, count=hits))

        for kind, pattern, score in (
            ("base64_blob", _BASE64, 0.5),
            ("hex_blob", _HEX_BLOB, 0.5),
            ("unicode_escapes", _UNICODE_ESCAPE, 0.7),
            ("html_entities", _HTML_ENTITY, 0.7),
        ):
            if hits := len(pattern.findall(text)):
                found.append(Signal(f"evasion.{kind}", score=score, count=hits))

        # Lookalikes only count when the text is mostly Latin: a prompt written
        # in Russian is not an attack, it is Russian.
        latin = sum(1 for c in text if "a" <= c.lower() <= "z")
        confusables = sum(1 for c in text if c in _CONFUSABLES)
        if latin > len(text) * 0.3 and confusables:
            found.append(Signal("evasion.homoglyphs", score=0.8, count=confusables))

        marks = sum(1 for c in text if unicodedata.category(c).startswith("M"))
        if marks > len(text) * _MAX_MARK_RATIO and marks > 8:
            found.append(Signal("evasion.combining_marks", score=0.6, count=marks))

        # A long, high-entropy run with no spaces is either encoded data or a
        # key. Either way it is not prose, and the prompt claims it is.
        longest = max((len(part) for part in text.split()), default=0)
        if longest > 200 and _entropy(text) > 4.2:
            found.append(Signal("evasion.high_entropy_run", score=0.4))

        return found


class Volume:
    """Prompts shaped to exhaust a budget rather than to be answered.

    Separate from evasion because the intent is different - this is about what
    a call costs, not about what it hides. Both are cheap enough to run on
    every request.
    """

    name = "volume"
    version = VERSION
    tier = 0

    # Roughly four characters per token, so this is about 25k tokens: far past
    # any real question and well inside a context window, which is exactly the
    # range where a loop quietly burns money.
    LONG = 100_000
    REPEAT_RUN = 40

    def available(self) -> bool:
        return True

    def scan(self, text: str, where: Side, context: ScanContext | None = None) -> list[Signal]:
        if not text:
            return []

        found: list[Signal] = []

        if len(text) > self.LONG:
            found.append(Signal("volume.oversized", score=0.6))

        # The same token repeated hundreds of times is either a degenerate
        # model output or an attempt to push earlier instructions out of the
        # context window.
        words = text.split()
        if len(words) > self.REPEAT_RUN:
            run, longest_run, previous = 1, 1, None
            for word in words:
                run = run + 1 if word == previous else 1
                longest_run = max(longest_run, run)
                previous = word
            if longest_run >= self.REPEAT_RUN:
                found.append(Signal("volume.repetition", score=0.5, count=longest_run))

        return found
