"""Credentials at rest.

Random credentials we issue — gateway API keys, session cookies, invite tokens,
CSRF tokens — are hashed with SHA-256. We never need the original back, only to
recognise one that is presented, and each is 32 random bytes, so a slow hash
would cost every request time and buy nothing. Passwords are different because
a person chose them; they live in `core.passwords`.

Secrets we must use later — provider keys, TOTP seeds — are encrypted with
AES-256-GCM under CREDENTIAL_KEY, because the original has to come back.

Message text that has to sit in Redis for a while — a cached answer, a replay
body — is sealed too, under a key derived per purpose. Redis persists to disk,
and a derived key that leaks opens one cache, not the provider keys.
"""

from __future__ import annotations

import base64
import functools
import hashlib
import hmac
import secrets
from dataclasses import dataclass
from enum import StrEnum

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.core.errors import ConfigurationError

KEY_PREFIX = "sentrara_live_"
TEST_KEY_PREFIX = "sentrara_test_"


def mint_api_key(*, test: bool = False) -> str:
    """Prefixed so credential scanners can find a leaked one."""
    return (TEST_KEY_PREFIX if test else KEY_PREFIX) + secrets.token_urlsafe(32)


def hash_api_key(raw: str) -> str:
    return hashlib.sha256(raw.strip().encode()).hexdigest()


def key_prefix(raw: str) -> str:
    """Enough to recognise a key in a list, useless to anyone who sees it."""
    return raw[: len(KEY_PREFIX) + 6]


def mint_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


@dataclass(frozen=True)
class Sealed:
    ciphertext: str
    nonce: str


def _key(key_hex: str | None) -> bytes:
    if not key_hex:
        raise ConfigurationError(
            "credential_key is not set, so secrets cannot be encrypted. "
            "Generate one with `openssl rand -hex 32`. Storing them in plaintext "
            "is not offered as an alternative."
        )
    return bytes.fromhex(key_hex)


def seal(plaintext: str, key_hex: str | None) -> Sealed:
    """AES-256-GCM. Authenticated, so a tampered ciphertext fails to decrypt
    rather than producing plausible garbage."""
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(_key(key_hex)).encrypt(nonce, plaintext.encode(), None)
    return Sealed(
        ciphertext=base64.b64encode(ciphertext).decode(),
        nonce=base64.b64encode(nonce).decode(),
    )


def unseal(sealed: Sealed, key_hex: str | None) -> str:
    return (
        AESGCM(_key(key_hex))
        .decrypt(base64.b64decode(sealed.nonce), base64.b64decode(sealed.ciphertext), None)
        .decode()
    )


class Vault(StrEnum):
    """What a derived key is for. The value is the HKDF `info`, so changing one
    makes everything sealed under it unreadable."""

    ANSWER_CACHE = "sentrara/redis/answer-cache/v1"
    IDEMPOTENCY = "sentrara/redis/idempotency/v1"
    # Webhook signing secrets and Slack/Discord URLs, at rest in Postgres.
    WEBHOOK_SECRET = "sentrara/operations/webhook-secret/v1"
    ALERT_CHANNEL = "sentrara/operations/alert-channel/v1"


_SEALED_PREFIX = "v1."


@functools.lru_cache(maxsize=8)
def _derived(key_hex: str, vault: Vault) -> AESGCM:
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=vault.value.encode()).derive(
        _key(key_hex)
    )
    return AESGCM(key)


@functools.lru_cache(maxsize=8)
def derived_key(key_hex: str, purpose: str) -> bytes:
    """A 32-byte key for one purpose, from CREDENTIAL_KEY with HKDF-SHA256."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=purpose.encode()).derive(
        _key(key_hex)
    )


def seal_value(plaintext: bytes, *, vault: Vault, key_hex: str | None, bound_to: str) -> str:
    """Seal a value for Redis. `bound_to` is authenticated but not stored, so
    a value copied under another key or another application does not open."""
    nonce = secrets.token_bytes(12)
    sealed = _derived(key_hex or "", vault).encrypt(nonce, plaintext, bound_to.encode())
    return _SEALED_PREFIX + base64.b64encode(nonce + sealed).decode()


def open_value(stored: str, *, vault: Vault, key_hex: str | None, bound_to: str) -> bytes | None:
    """The plaintext, or None for anything that is not a value sealed here
    under this exact binding: tampered, moved, truncated or left by an older build."""
    if not stored.startswith(_SEALED_PREFIX):
        return None
    try:
        raw = base64.b64decode(stored[len(_SEALED_PREFIX) :], validate=True)
        if len(raw) < 12 + 16:
            return None
        return _derived(key_hex or "", vault).decrypt(raw[:12], raw[12:], bound_to.encode())
    except (InvalidTag, ValueError):
        return None


def mask(secret: str) -> str:
    """Enough to recognise a credential, useless to anyone who intercepts it."""
    s = secret.strip()
    return "••••" if len(s) <= 8 else f"{s[:3]}…{s[-4:]}"
