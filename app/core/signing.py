"""Checkpoint signatures anyone can check.

The ledger's first checkpoints were HMACs, which only the holder of the secret
can verify, and that same holder could forge one. An auditor checking an export
offline needs to verify without being able to sign, so checkpoints are Ed25519:
the private key is derived from CHECKPOINT_KEY (outside the database, as
before) and the public key is shown on the website and carried in every export.

The signed material names the chain and the organisation, so a signature over
one organisation's audit head cannot be passed off as another's ledger head.
"""

from __future__ import annotations

from functools import lru_cache

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from app.core.crypto import derived_key

ALGORITHM = "ed25519"
PURPOSE = "sentrara/checkpoint/ed25519/v1"


def material(chain: str, organization_id: str, seq: int, head_hash: str) -> bytes:
    """What is signed. infra/verify_export.py rebuilds exactly this."""
    return f"sentrara-checkpoint|{chain}|{organization_id}|{seq}|{head_hash}".encode()


def export_material(
    chain: str, organization_id: str, last_seq: int, head_hash: str, exported_at: str
) -> bytes:
    """An export's own head: without it, an export shorter than one checkpoint
    interval carries no signature, and a self-consistent chain proves nothing."""
    return (
        f"sentrara-export|{chain}|{organization_id}|{last_seq}|{head_hash}|{exported_at}"
    ).encode()


def sign_bytes(checkpoint_key: str | None, data: bytes) -> str | None:
    if not checkpoint_key:
        return None
    return _private(checkpoint_key).sign(data).hex()


@lru_cache(maxsize=4)
def _private(checkpoint_key: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(derived_key(checkpoint_key, PURPOSE))


def public_key_hex(checkpoint_key: str | None) -> str | None:
    if not checkpoint_key:
        return None
    raw = (
        _private(checkpoint_key)
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    return raw.hex()


def sign(
    checkpoint_key: str | None, chain: str, organization_id: str, seq: int, head_hash: str
) -> str | None:
    """The signature in hex, or None when no key is configured (development only;
    production refuses to start without one)."""
    if not checkpoint_key:
        return None
    return _private(checkpoint_key).sign(material(chain, organization_id, seq, head_hash)).hex()


def verify(
    public_key: str | None,
    signature: str | None,
    chain: str,
    organization_id: str,
    seq: int,
    head_hash: str,
) -> bool:
    if not public_key or not signature:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key)).verify(
            bytes.fromhex(signature), material(chain, organization_id, seq, head_hash)
        )
    except (InvalidSignature, ValueError):
        return False
    return True
