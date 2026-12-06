"""Sealing values for Redis: per-purpose keys, bound to where they are stored."""

from __future__ import annotations

import base64
import secrets

import pytest

from app.core.crypto import Vault, open_value, seal, seal_value, unseal
from app.core.errors import ConfigurationError

KEY = secrets.token_hex(32)
BOUND = "app-1:answer:app-1:abc"


def sealed(text: bytes = b"an answer") -> str:
    return seal_value(text, vault=Vault.ANSWER_CACHE, key_hex=KEY, bound_to=BOUND)


def test_a_sealed_value_opens_where_it_was_stored() -> None:
    assert open_value(sealed(), vault=Vault.ANSWER_CACHE, key_hex=KEY, bound_to=BOUND) == (
        b"an answer"
    )


def test_the_same_value_seals_differently_each_time() -> None:
    assert sealed() != sealed()


@pytest.mark.parametrize(
    ("vault", "key_hex", "bound_to"),
    [
        (Vault.IDEMPOTENCY, KEY, BOUND),
        (Vault.ANSWER_CACHE, secrets.token_hex(32), BOUND),
        (Vault.ANSWER_CACHE, KEY, "app-2:answer:app-2:abc"),
        (Vault.ANSWER_CACHE, KEY, "app-1:answer:app-1:abd"),
    ],
    ids=["other-vault", "other-master-key", "other-application", "other-redis-key"],
)
def test_it_opens_nowhere_else(vault: Vault, key_hex: str, bound_to: str) -> None:
    assert open_value(sealed(), vault=vault, key_hex=key_hex, bound_to=bound_to) is None


@pytest.mark.parametrize(
    "stored",
    [
        "plain text",
        "v1.",
        "v1.not base64!",
        "v1." + base64.b64encode(b"short").decode(),
        '{"body": {}}',
    ],
)
def test_anything_else_is_unreadable_rather_than_an_error(stored: str) -> None:
    assert open_value(stored, vault=Vault.ANSWER_CACHE, key_hex=KEY, bound_to=BOUND) is None


def test_one_flipped_byte_is_unreadable() -> None:
    raw = bytearray(base64.b64decode(sealed()[3:]))
    raw[-1] ^= 0x01
    tampered = "v1." + base64.b64encode(bytes(raw)).decode()
    assert open_value(tampered, vault=Vault.ANSWER_CACHE, key_hex=KEY, bound_to=BOUND) is None


def test_a_derived_key_cannot_open_a_provider_key() -> None:
    """Provider keys are sealed under the master key itself; a value sealed under
    a derived one is not interchangeable with them in either direction."""
    provider = seal("gsk_not_a_real_key", KEY)
    as_vault = (
        "v1."
        + base64.b64encode(
            base64.b64decode(provider.nonce) + base64.b64decode(provider.ciphertext)
        ).decode()
    )
    assert open_value(as_vault, vault=Vault.ANSWER_CACHE, key_hex=KEY, bound_to=BOUND) is None
    assert unseal(provider, KEY) == "gsk_not_a_real_key"


def test_without_a_master_key_nothing_is_sealed() -> None:
    with pytest.raises(ConfigurationError):
        seal_value(b"x", vault=Vault.IDEMPOTENCY, key_hex=None, bound_to=BOUND)
