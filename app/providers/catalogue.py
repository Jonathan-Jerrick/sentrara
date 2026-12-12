"""The models a connected provider serves for chat, cached for an hour.

Used by `/v1/models` and by routing: a model named the way the provider's own
docs name it (`openai/gpt-oss-20b` on Groq) reaches the connected provider
when it serves that exact id.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx

from app.core import jsonio
from app.core.errors import ProviderKeyRefused
from app.core.logging import get_logger
from app.db.redis import UNAVAILABLE, Purpose, client
from app.providers import client as http
from app.providers.registry import Provider

logger = get_logger(__name__)

_TTL_S = 60 * 60
# Groq and OpenAI report no modality, so non-chat models are recognised by name.
_NOT_CHAT = (
    "whisper",
    "tts",
    "orpheus",
    "prompt-guard",
    "embed",
    "moderation",
    "dall-e",
    "transcribe",
)
# Together reports a type; these can chat.
_CHAT_TYPES = frozenset({"chat", "language", "code"})


def chats(entry: dict[str, Any]) -> bool:
    model = str(entry.get("id") or "").lower()
    if not model or entry.get("active") is False:
        return False
    kind = entry.get("type")
    if isinstance(kind, str) and kind.lower() not in _CHAT_TYPES:
        return False
    return not any(word in model for word in _NOT_CHAT)


def _key(application_id: Any, provider: Provider) -> str:
    return f"models:{application_id}:{provider.id}"


async def chat_models(
    application_id: Any, provider: Provider, api_key: Callable[[], str], *, refresh: bool = False
) -> list[str] | None:
    """The provider's chat models, or None when it could not be asked. A key the
    provider refuses raises ProviderKeyRefused. The key is decrypted only when
    the list is fetched."""
    redis = client(Purpose.CACHE)
    if not refresh:
        try:
            cached = await redis.get(_key(application_id, provider))
            if cached:
                return list(jsonio.loads(cached))
        except UNAVAILABLE:
            logger.warning("model list cache unavailable")
    try:
        response = await http.client().get(
            f"{provider.base_url}/models", headers=http.auth_headers(api_key()), timeout=10.0
        )
    except httpx.HTTPError:
        return None
    if response.status_code == 401:
        raise ProviderKeyRefused(provider.id, provider.label)
    if response.status_code != 200:
        return None
    ids = sorted(
        str(entry["id"])
        for entry in response.json().get("data") or []
        if isinstance(entry, dict) and chats(entry)
    )
    try:
        await redis.set(_key(application_id, provider), jsonio.dumps(ids), ex=_TTL_S)
    except UNAVAILABLE:
        logger.warning("model list cache unavailable, list not stored")
    return ids
