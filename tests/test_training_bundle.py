"""The sealed training bundle on its own: it opens only with the key it was
sealed under, and anything that is not a bundle is refused before decrypting."""

from __future__ import annotations

import secrets

import pytest
from cryptography.exceptions import InvalidTag

from app.training import bundle


def test_a_bundle_opens_with_its_key_and_only_its_key() -> None:
    key = secrets.token_bytes(32)
    contents = {"version": 1, "samples": [{"id": "s1"}]}
    raw = bundle.seal(contents, key)
    assert bundle.open_bundle(raw, key) == contents
    with pytest.raises(InvalidTag):
        bundle.open_bundle(raw, secrets.token_bytes(32))
    assert bundle.digest(raw) != bundle.digest(bundle.seal(contents, key))


def test_a_file_that_is_not_a_bundle_is_refused_before_any_decryption() -> None:
    with pytest.raises(ValueError, match="not a training bundle"):
        bundle.open_bundle(b"PK\x03\x04 a zip file", secrets.token_bytes(32))
