"""Per-customer data keys. Each consenting customer gets a random 256-bit key that
seals their training text; the key is stored only wrapped under TRAINING_KEY with
the organisation and end user as associated data. Deleting the key's row makes
every sample sealed under it unreadable, wherever a copy of the samples went."""

from __future__ import annotations

import base64
import secrets
import uuid

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import delete, exists, func, literal, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.crypto import derived_key
from app.core.errors import ConfigurationError
from app.db.models import DataKey, EndUser, Organization, TrainingSample
from app.db.session import session_scope

_PREFIX = "v1."
# Access reports with no training text in them are sealed under a key derived
# from CREDENTIAL_KEY for this purpose alone.
REPORT_PURPOSE = "sentrara/privacy/access-report/v1"


def training_key() -> bytes:
    value = get_settings().training_key
    if not value:
        raise ConfigurationError("TRAINING_KEY is not set, so training text cannot be sealed.")
    return bytes.fromhex(value)


def configured() -> bool:
    return bool(get_settings().training_key)


def _encode(nonce: bytes, sealed: bytes) -> str:
    return _PREFIX + base64.b64encode(nonce + sealed).decode()


def _decode(stored: str) -> tuple[bytes, bytes]:
    if not stored.startswith(_PREFIX):
        raise ValueError("not a sealed value")
    raw = base64.b64decode(stored[len(_PREFIX) :], validate=True)
    return raw[:12], raw[12:]


def seal(key: bytes, plaintext: bytes, bound_to: str) -> str:
    nonce = secrets.token_bytes(12)
    return _encode(nonce, AESGCM(key).encrypt(nonce, plaintext, bound_to.encode()))


def open_sealed(key: bytes, stored: str, bound_to: str) -> bytes:
    nonce, sealed = _decode(stored)
    return AESGCM(key).decrypt(nonce, sealed, bound_to.encode())


def binding(organization_id: uuid.UUID | str, end_user_id: uuid.UUID | str) -> str:
    return f"{organization_id}:{end_user_id}"


def sample_binding(
    organization_id: uuid.UUID | str, end_user_id: uuid.UUID | str, call_id: uuid.UUID | str
) -> str:
    return f"{organization_id}:{end_user_id}:{call_id}"


def wrap(data_key: bytes, organization_id: uuid.UUID, end_user_id: uuid.UUID) -> str:
    return seal(training_key(), data_key, binding(organization_id, end_user_id))


def unwrap(wrapped: str, organization_id: uuid.UUID, end_user_id: uuid.UUID) -> bytes:
    return open_sealed(training_key(), wrapped, binding(organization_id, end_user_id))


def report_key() -> bytes:
    return derived_key(get_settings().credential_key or "", REPORT_PURPOSE)


async def data_key_for(
    organization_id: uuid.UUID, application_id: uuid.UUID, end_user_id: uuid.UUID
) -> bytes | None:
    """The customer's data key, made on first use. None once they have withdrawn
    consent or been erased: a withdrawal never gets a fresh key."""
    fresh = secrets.token_bytes(32)
    candidate = wrap(fresh, organization_id, end_user_id)
    async with session_scope() as session:
        allowed = select(
            literal(end_user_id),
            literal(organization_id),
            literal(application_id),
            literal(candidate),
        ).where(
            exists().where(
                EndUser.id == end_user_id,
                EndUser.organization_id == organization_id,
                EndUser.consent_withdrawn_at.is_(None),
            )
        )
        await session.execute(
            insert(DataKey)
            .from_select(
                ["end_user_id", "organization_id", "application_id", "wrapped_key"], allowed
            )
            .on_conflict_do_nothing(index_elements=["end_user_id"])
        )
        stored = (
            await session.execute(
                select(DataKey.wrapped_key).where(
                    DataKey.end_user_id == end_user_id,
                    DataKey.organization_id == organization_id,
                )
            )
        ).scalar_one_or_none()
    if stored is None:
        return None
    try:
        return unwrap(stored, organization_id, end_user_id)
    except (InvalidTag, ValueError):
        return None


async def stored_key(
    session: AsyncSession, organization_id: uuid.UUID, end_user_id: uuid.UUID
) -> bytes | None:
    stored = (
        await session.execute(
            select(DataKey.wrapped_key).where(
                DataKey.end_user_id == end_user_id, DataKey.organization_id == organization_id
            )
        )
    ).scalar_one_or_none()
    if stored is None or not configured():
        return None
    try:
        return unwrap(stored, organization_id, end_user_id)
    except (InvalidTag, ValueError):
        return None


def affected(result: object) -> int:
    return int(getattr(result, "rowcount", 0) or 0)


async def forget(
    session: AsyncSession, organization_id: uuid.UUID, end_user_id: uuid.UUID
) -> dict[str, int]:
    """Delete a customer's samples and their data key."""
    samples = await session.execute(
        delete(TrainingSample).where(
            TrainingSample.organization_id == organization_id,
            TrainingSample.end_user_id == end_user_id,
        )
    )
    keys = await session.execute(
        delete(DataKey).where(
            DataKey.organization_id == organization_id, DataKey.end_user_id == end_user_id
        )
    )
    return {"training_samples": affected(samples), "data_keys": affected(keys)}


async def training_on_somewhere(session: AsyncSession) -> bool:
    return bool(
        (
            await session.execute(select(func.count()).where(Organization.training_enabled))
        ).scalar_one()
    )


async def assert_startable() -> None:
    """Production refuses to start with training on and no TRAINING_KEY."""
    settings = get_settings()
    if not settings.is_production or settings.training_key:
        return
    async with session_scope() as session:
        if await training_on_somewhere(session):
            raise ConfigurationError(
                "env=production with training switched on requires training_key. "
                "Generate one with: openssl rand -hex 32"
            )
