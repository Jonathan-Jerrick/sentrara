"""The name recogniser never reads more tokens than it was built for, however
few words the text has: one word can be thousands of tokens."""

from __future__ import annotations

from typing import Any

from app.ml import gliner
from app.ml.registry import ENTITIES
from app.modules.detect import entities
from app.modules.detect.base import Side
from app.modules.detect.models import Entities
from tests.models import need_model


def _model() -> Any:
    return need_model(ENTITIES.key)


def test_words_that_tokenize_large_are_cut_to_the_token_limit() -> None:
    model = _model()
    text = "᚛ᚄᚓᚐᚋᚒᚄ" * 285
    located, cut = gliner.fit(
        model.tokenizer, gliner.words(text), tuple(entities.LABELS), ENTITIES.max_tokens
    )
    assert cut
    fed = gliner.feed(model.tokenizer, [w for w, _, _ in located], tuple(entities.LABELS))
    assert len(fed["input_ids"][0]) <= ENTITIES.max_tokens


def test_such_a_message_is_partly_checked_not_a_crash() -> None:
    _model()
    scanned = Entities().scan("᚛ᚄᚓᚐᚋᚒᚄ" * 285, Side.PROMPT)
    assert scanned.partial == "truncated"


def test_ordinary_text_is_untouched() -> None:
    model = _model()
    located = gliner.words("My name is Asha Kumar and I live in Bandra West, Mumbai.")
    kept, cut = gliner.fit(model.tokenizer, located, tuple(entities.LABELS), ENTITIES.max_tokens)
    assert kept == located
    assert not cut


def test_a_short_first_word_is_kept_when_the_next_is_too_long() -> None:
    model = _model()
    located = gliner.words("Asha " + "ᚄᚓᚐᚋᚒ" * 600)
    kept, cut = gliner.fit(model.tokenizer, located, tuple(entities.LABELS), ENTITIES.max_tokens)
    assert cut
    assert [w for w, _, _ in kept] == ["Asha"]
