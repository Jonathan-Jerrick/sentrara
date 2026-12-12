"""`/v1/chat/completions` and `/v1/models`, exactly as an OpenAI SDK expects. Checks
run in order of cost; the decisions live in `pipeline`, this module turns them into bytes."""

from __future__ import annotations

import hashlib
import re
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any
from urllib.parse import quote

import httpx
from cryptography.exceptions import InvalidTag
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, StreamingResponse
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import jsonio
from app.core.config import Settings, get_settings
from app.core.crypto import Vault, open_value, seal_value
from app.core.errors import (
    AllowanceExhausted,
    AppError,
    BadRequest,
    CustomerRequired,
    CustomerSuspended,
    DatabaseUnavailable,
    IdempotencyInProgress,
    IdempotencyKeyReused,
    ModelNotAllowed,
    NoProviderConfigured,
    PayloadTooLarge,
    PolicyBlocked,
    ProviderKeyRefused,
    RateLimited,
    RecordingUnavailable,
    SpendCapReached,
    UpstreamError,
    UpstreamUnavailable,
)
from app.core.logging import get_logger, request_id_var
from app.db.models import Application, EndUser, ProviderConnection, RecordingRefusal
from app.db.redis import UNAVAILABLE, Purpose, client
from app.db.session import session_scope
from app.deps import SessionDep
from app.modules.customers import service as customers
from app.modules.gateway import admission, idempotency, optimise, pipeline, real_calls, upstream
from app.modules.gateway.deps import Caller, CallerDep, enforce_rate_limit
from app.modules.gateway.guard import StreamGuard
from app.modules.gateway.relay import Relay
from app.modules.governance import engine as governance
from app.modules.governance.rules import HistoryCondition, Outcome, Rule, history_key
from app.modules.grounding import check as groundedness
from app.modules.ledger import emit
from app.modules.privacy import sampler
from app.modules.privacy import service as privacy
from app.modules.review import service as review
from app.providers import catalogue, mock
from app.providers.registry import DEMO, PROVIDERS, Provider, parse_model, strip_unsupported

logger = get_logger(__name__)

router = APIRouter(tags=["gateway"])

_MAX_DOCUMENTS = 50


def _allowed(application: Application, provider: Provider, model: str) -> bool:
    allowed = set(application.allowed_models or ())
    return not allowed or bool({f"{provider.id}/{model}", model} & allowed)


def _route(requested: str, connected: Provider | None) -> tuple[Provider, str]:
    """Which provider answers, and the model id it is asked for. The demo model answers
    every name as the client wrote it."""
    if connected is not None and connected.simulated:
        model = requested.strip().removeprefix(f"{DEMO.id}/")
        if not model:
            raise BadRequest("`model` is required.", param="model")
        return connected, model
    return parse_model(requested, default=connected.id if connected else None)


async def _reroute(
    application: Application,
    connection: ProviderConnection,
    requested: str,
    provider: Provider,
    model: str,
) -> tuple[Provider, str, str | None, AppError | None]:
    """A model named the way the connected provider's docs name it
    (`openai/gpt-oss-20b` on Groq) goes to that provider when it serves that
    exact id. Otherwise the route stands, with the id that would work if any.
    When the connected provider cannot be asked, its failure is what the call
    is refused with, not the provider parsed from the name: that one was never
    going to be used."""
    connected = PROVIDERS[connection.provider]
    try:
        served = await catalogue.chat_models(
            application.id, connected, lambda: pipeline.unseal_key(connection)
        )
    except ProviderKeyRefused as exc:
        return provider, model, None, exc
    if served is None:
        unreachable = UpstreamUnavailable(
            f"{connected.label}, the provider connected to this application, could not be "
            "asked which models it serves. Please try again in a few minutes.",
            retry_after_s=30,
        )
        return provider, model, None, unreachable
    if requested in served:
        return connected, requested, None, None
    return provider, model, (f"{connected.id}/{model}" if model in served else None), None


# Postgres stores no NUL in text and no lone surrogate in JSON, and an
# identifier has no use for a control character. Refused here, a value like
# that can never reach the record stream, where it would stop the worker from
# writing the organisation's ledger.
_UNSTORABLE = re.compile("[\x00-\x1f\x7f\ud800-\udfff]")


def _identifier(value: str, param: str) -> str:
    if _UNSTORABLE.search(value):
        raise BadRequest(
            f"`{param}` contains a control character or text that is not valid Unicode.",
            param=param,
        )
    return value


def _grounding(payload: dict[str, Any]) -> tuple[list[dict[str, str]], dict[str, Any] | None]:
    """Take `sentrara.context` out of the body before anything is forwarded.

    The documents stay in memory for the groundedness check; the record keeps
    their count, ids and one hash over them.
    """
    extra = payload.pop("sentrara", None)
    if extra is None:
        return [], None
    if not isinstance(extra, dict):
        raise BadRequest("`sentrara` must be an object.", param="sentrara")
    documents = extra.get("context") or []
    if not isinstance(documents, list) or len(documents) > _MAX_DOCUMENTS:
        raise BadRequest(
            f"`sentrara.context` must be a list of at most {_MAX_DOCUMENTS} documents.",
            param="sentrara.context",
        )
    kept: list[dict[str, str]] = []
    for document in documents:
        if (
            not isinstance(document, dict)
            or not isinstance(document.get("text"), str)
            or not isinstance(document.get("id", ""), str)
        ):
            raise BadRequest(
                'Each context document is {"id": string, "text": string}.',
                param="sentrara.context",
            )
        document_id = _identifier(str(document.get("id") or "")[:128], "sentrara.context")
        kept.append({"id": document_id, "text": document["text"]})
    digest = hashlib.sha256(jsonio.dumps([[d["id"], d["text"]] for d in kept])).hexdigest()
    return kept, {"count": len(kept), "ids": [d["id"] for d in kept], "sha256": digest}


def _customer(request: Request, payload: dict[str, Any]) -> str | None:
    """The company's own customer id: the header, else OpenAI's `user` field."""
    raw = request.headers.get("x-sentrara-user") or payload.get("user")
    text = str(raw).strip()[:200] if raw else ""
    return _identifier(text, "user") or None


def _headers(
    context: pipeline.Context,
    outcome: str,
    redactions: int,
    allowance: customers.Allowance | None,
    *,
    spent: int = 0,
    message: str | None = None,
) -> dict[str, str]:
    headers = {
        "x-sentrara-call-id": str(context.call_id),
        "x-sentrara-outcome": outcome,
        "x-sentrara-redactions": str(redactions),
        "x-request-id": request_id_var.get(),
    }
    if allowance is None or allowance.left is None:
        headers["x-sentrara-allowance-left"] = "unlimited"
    else:
        headers["x-sentrara-allowance-left"] = str(max(0, allowance.left - spent))
        total = allowance.total or 0
        if total and allowance.used + spent >= customers.WARN_AT * total:
            headers["x-sentrara-allowance-warning"] = "true"
    if message:
        # Percent-encoded: header values are Latin-1, and a customer message
        # may well be in Hindi.
        headers["x-sentrara-message"] = quote(message, safe=" .,!?'-")
    if context.stripped:
        headers["x-sentrara-stripped-params"] = ",".join(sorted(context.stripped))
    if context.request_redactions and context.redacted_types:
        headers["x-sentrara-redacted-types"] = ",".join(context.redacted_types)
    if context.reservation is not None and context.reservation.lowered:
        # The answer cap was lowered to what the customer's allowance has left.
        headers["x-sentrara-max-tokens-lowered"] = str(context.reservation.cap)
    return headers


@router.get("/v1/models", summary="Models this application may use (OpenAI-compatible)")
async def list_models(caller: CallerDep, session: SessionDep) -> dict[str, Any]:
    await enforce_rate_limit(caller)
    application = caller.application
    connection = await pipeline.provider_connection(session, application)
    connected = PROVIDERS.get(connection.provider) if connection else None
    allowed = set(application.allowed_models or ())

    if connected is not None and connected.simulated and not caller.is_test:
        # The demo answers whatever it is asked for (see `_route`), so what it
        # lists is what the application allows, named as allowed.
        names = sorted(allowed) or [f"{DEMO.id}/{m}" for m in mock.MODELS]
        return {
            "object": "list",
            "data": [
                {"id": name, "object": "model", "created": 0, "owned_by": DEMO.id} for name in names
            ],
        }

    if caller.is_test:
        prefix = connection.provider if connection else "groq"
        ids = list(mock.MODELS)
    else:
        if connection is None or connection.provider not in PROVIDERS:
            raise NoProviderConfigured("model provider")
        prefix = connection.provider
        served = await catalogue.chat_models(
            application.id,
            PROVIDERS[prefix],
            lambda: pipeline.unseal_key(connection),
            refresh=True,
        )
        if served is None:
            raise UpstreamError("The provider did not list its models.")
        ids = served

    return {
        "object": "list",
        "data": [
            {"id": f"{prefix}/{model}", "object": "model", "created": 0, "owned_by": prefix}
            for model in sorted(ids)
            if not allowed or {f"{prefix}/{model}", model} & allowed
        ],
    }


_ANSWER_TTL_S = 24 * 60 * 60


def _sensitive(findings: dict[str, Any]) -> bool:
    """Personal data or a secret on either side: such a call is never cached."""
    return any(kind.startswith(("pii.", "secret.")) for kind in findings)


# Stored answers are message text, and Redis writes to disk, so each is sealed
# under the answer cache's own key and bound to its application and Redis key.
def _binding(application_id: uuid.UUID, key: str) -> str:
    return f"{application_id}:{key}"


async def _cached(application_id: uuid.UUID, key: str) -> dict[str, Any] | None:
    try:
        raw = await client(Purpose.CACHE).get(key)
    except UNAVAILABLE:
        logger.warning("answer cache unavailable, call forwarded")
        return None
    if raw is None:
        return None
    try:
        opened = open_value(
            raw,
            vault=Vault.ANSWER_CACHE,
            key_hex=get_settings().credential_key,
            bound_to=_binding(application_id, key),
        )
        entry = jsonio.loads(opened) if opened is not None else None
    except (InvalidTag, ValueError):
        entry = None
    if isinstance(entry, dict) and isinstance(entry.get("body"), dict):
        return entry
    # Tampered, moved or unreadable: a miss, and gone so it is not tried again.
    logger.warning("discarding an unreadable cached answer")
    await _forget(key)
    return None


async def _store(application_id: uuid.UUID, key: str, entry: dict[str, Any]) -> None:
    try:
        sealed = seal_value(
            jsonio.dumps(entry),
            vault=Vault.ANSWER_CACHE,
            key_hex=get_settings().credential_key,
            bound_to=_binding(application_id, key),
        )
        await client(Purpose.CACHE).set(key, sealed, ex=_ANSWER_TTL_S)
    except UNAVAILABLE:
        logger.warning("answer cache unavailable, answer not stored")


async def _forget(key: str) -> None:
    try:
        await client(Purpose.CACHE).delete(key)
    except UNAVAILABLE:
        logger.warning("answer cache unavailable, stale answer not removed")


def sampler_ready() -> bool:
    """Without TRAINING_KEY nothing can be sealed, so nothing is sampled."""
    return bool(get_settings().training_key)


async def _unrecorded(application: Application, is_test: bool, call_id: uuid.UUID) -> AppError:
    """The 503 the ledger cannot hold, counted in Postgres for the built-in alert.
    Best effort: Postgres being down too is no reason to fail differently."""
    try:
        async with session_scope() as own:
            own.add(
                RecordingRefusal(
                    organization_id=application.organization_id,
                    application_id=application.id,
                    call_id=call_id,
                    is_test=is_test,
                )
            )
    except (SQLAlchemyError, OSError, DatabaseUnavailable):
        logger.warning("could not count a recording refusal", extra={"call_id": str(call_id)})
    return _tag(RecordingUnavailable(), call_id, "refused")


def _tag(exc: AppError, call_id: uuid.UUID, outcome: str) -> AppError:
    exc.response_headers = {
        "x-sentrara-call-id": str(call_id),
        "x-sentrara-outcome": outcome,
    }
    return exc


class _Held:
    """What a call holds until it ends: a large-request slot, an allowance
    reservation. Freed when the handler returns, or by a stream's end."""

    def __init__(self) -> None:
        self.releases: list[Callable[[], Awaitable[None]]] = []
        self.by_stream = False

    async def free(self) -> None:
        releases, self.releases = self.releases, []
        for release in releases:
            try:
                await release()
            except Exception:
                logger.exception("could not free what a call held")


def _well_formed(message: Any) -> bool:
    """An object whose role, if any, is text and whose content is text, a list of
    parts or null, as every provider defines it. Anything else once reached the
    scanner, which reads them that way, and answered 500."""
    return (
        isinstance(message, dict)
        and isinstance(message.get("role", ""), str)
        and isinstance(message.get("content"), (str, list, type(None)))
    )


# What the handler reads, for the OpenAPI document. The body is parsed by hand
# (anything else is forwarded as the provider defines it), so this states the
# shape a well-formed call has, not every field a provider accepts.
_CHAT_BODY: dict[str, Any] = {
    "type": "object",
    "required": ["model", "messages"],
    "properties": {
        "model": {"type": "string", "minLength": 1, "maxLength": 200},
        "messages": {
            "type": "array",
            "minItems": 1,
            "maxItems": 50,
            "items": {
                "type": "object",
                "required": ["role", "content"],
                "properties": {
                    "role": {
                        "type": "string",
                        "enum": ["system", "developer", "user", "assistant", "tool"],
                    },
                    # Text, a list of parts, or null (an assistant turn that only calls tools).
                    "content": {
                        "anyOf": [
                            {"type": "string", "minLength": 1, "maxLength": 2000},
                            {
                                "type": "array",
                                "maxItems": 20,
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "type": {"type": "string", "enum": ["text"]},
                                        "text": {"type": "string", "maxLength": 2000},
                                    },
                                },
                            },
                            {"type": "null"},
                        ]
                    },
                },
            },
        },
        "stream": {"type": "boolean"},
        "max_tokens": {"type": "integer", "minimum": 1, "maximum": 4096},
        "user": {"type": "string", "minLength": 1, "maxLength": 200},
        "sentrara": {
            "type": "object",
            "properties": {
                "context": {
                    "type": "array",
                    "maxItems": _MAX_DOCUMENTS,
                    "items": {
                        "type": "object",
                        "required": ["text"],
                        "properties": {
                            "id": {"type": "string", "maxLength": 128},
                            "text": {"type": "string", "maxLength": 2000},
                        },
                    },
                }
            },
        },
    },
}


@router.post(
    "/v1/chat/completions",
    summary="Chat completions (OpenAI-compatible)",
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": _CHAT_BODY}},
        }
    },
    # The provider's body, forwarded; a response model would re-serialise it.
    response_model=None,
)
async def chat_completions(
    request: Request, caller: CallerDep, session: SessionDep
) -> JSONResponse | StreamingResponse:
    held = _Held()
    try:
        return await _chat(request, caller, session, held)
    finally:
        if not held.by_stream:
            await held.free()


@dataclass
class _Call:
    """One call's state, built up by the steps below in the order the checks run."""

    request: Request
    caller: Caller
    session: AsyncSession
    held: _Held
    settings: Settings
    started: float
    # Assigned before any check, so every refusal can name the call it refused.
    call_id: uuid.UUID
    raw: bytes = b""
    payload: dict[str, Any] = field(default_factory=dict)
    grounding: list[dict[str, str]] = field(default_factory=list)
    context_meta: dict[str, Any] | None = None
    requested: str = ""
    fingerprint: str = ""
    connection: ProviderConnection | None = None
    connected: Provider | None = None
    provider: Provider = DEMO
    model: str = ""
    instead: str | None = None
    unroutable: AppError | None = None
    flat: Any = None
    external: str | None = None
    consent: bool = False
    end_session: str | None = None
    end_user: EndUser | None = None
    removed: list[str] = field(default_factory=list)
    idempotency_key: str | None = None
    allowance: customers.Allowance | None = None
    reservation: customers.Reservation | None = None
    wants_stream: bool = False
    context: pipeline.Context | None = None
    capture: upstream.Capture = field(default_factory=upstream.Capture)
    request_message: str | None = None
    cache_state: str | None = None
    cache_key: str | None = None
    api_key: str = ""
    http: httpx.AsyncClient | None = None
    steer: dict[str, str] | None = None
    real: bool = False

    @property
    def application(self) -> Application:
        return self.caller.application

    @property
    def ctx(self) -> pipeline.Context:
        assert self.context is not None
        return self.context

    @property
    def _recorded_provider(self) -> Provider:
        # A connected provider that could not be asked is where the failure is.
        if self.unroutable is not None and self.connected is not None:
            return self.connected
        return self.provider

    @property
    def _recorded_model(self) -> str:
        """As the provider that answers names it, like every answered call: the
        connected provider's own prefix comes off. A route that never reached
        the connected provider keeps the name the client sent, not one parsed
        for a provider that was never going to answer."""
        if self.connected is not None and self.provider is not self.connected:
            return self.requested or self.model
        return self.model

    async def refuse(self, exc: AppError, signals: dict[str, Any] | None = None) -> AppError:
        """Record a refusal that needed no scan, and tag the error with its id."""
        await pipeline.record_refusal(
            call_id=self.call_id,
            application=self.application,
            api_key_id=self.caller.key_id,
            is_test=self.caller.is_test,
            provider=mock.MOCK if self.caller.is_test else self._recorded_provider,
            model=self._recorded_model,
            prompt_text=self.flat.text,
            started=self.started,
            # As the OpenAI-shaped error names it, so the client and the record agree.
            reason=str(exc.code).lower(),
            customer=self.external,
            end_user_id=self.end_user.id if self.end_user else None,
            consent=self.consent,
            session_id=self.end_session,
            signals=signals,
        )
        return _tag(exc, self.call_id, "refused")


async def _chat(
    request: Request, caller: CallerDep, session: SessionDep, held: _Held
) -> JSONResponse | StreamingResponse:
    call = _Call(
        request=request,
        caller=caller,
        session=session,
        held=held,
        settings=get_settings(),
        started=time.perf_counter(),
        call_id=uuid.uuid4(),
    )
    await _read(call)
    # No unrecorded call reaches a provider: refuse before doing anything else.
    # This refusal is the one that cannot be recorded, so it is logged.
    if not await emit.ready():
        logger.warning("recording unavailable, call refused", extra={"call_id": str(call.call_id)})
        raise await _unrecorded(call.application, caller.is_test, call.call_id)
    await _choose_provider(call)
    await _limits(call)
    await _customer_state(call)
    if (replay := await _replay(call)) is not None:
        return replay
    await _allowance(call)
    await _reserve(call)
    if not await _claim(call):
        # Another attempt of this call holds the key: its answer, if it has one.
        if (replay := await _replay(call)) is not None:
            return replay
        raise await call.refuse(IdempotencyInProgress())
    await _inspect(call)
    if call.ctx.inspection.blocked:
        raise await _blocked(call)
    _prepare(call)
    if (hit := await _from_cache(call)) is not None:
        return hit
    if call.reservation is not None and call.reservation.lowered:
        # After the cache key, which a cap lowered to what is left of the
        # allowance must not change: a stored answer costs nothing.
        optimise.cap_answer(call.payload, call.reservation.cap)
    # Past the verdict, so the call is going out. Only now is the key decrypted.
    _credentials(call)
    if call.real:
        await real_calls.begin(call.call_id)
    if not call.wants_stream:
        return await _complete(call)
    return await _stream(call)


async def _read(call: _Call) -> None:
    try:
        call.raw = await admission.read_body(call.request, call.settings.max_body_bytes)
    except PayloadTooLarge as exc:
        raise _tag(exc, call.call_id, "refused") from None
    try:
        payload: dict[str, Any] = jsonio.loads(call.raw)
    except Exception as exc:
        raise BadRequest("Request body is not valid JSON.") from exc
    if not isinstance(payload, dict):
        raise BadRequest("Request body must be a JSON object.")
    if not isinstance(payload.get("messages"), list) or not payload["messages"]:
        raise BadRequest("`messages` must be a non-empty array.", param="messages")
    if not all(_well_formed(message) for message in payload["messages"]):
        raise BadRequest(
            "Each message must be an object with a role and content.", param="messages"
        )
    call.payload = payload


async def _choose_provider(call: _Call) -> None:
    payload = call.payload
    call.grounding, call.context_meta = _grounding(payload)
    call.requested = _identifier(str(payload.get("model") or ""), "model")
    # Over the request as the client sent it, before anything here changes it.
    call.fingerprint = idempotency.fingerprint(
        model=call.requested, payload=payload, documents=(call.context_meta or {}).get("sha256", "")
    )
    call.connection = await pipeline.provider_connection(call.session, call.application)
    call.connected = PROVIDERS.get(call.connection.provider) if call.connection else None
    call.provider, call.model = _route(call.requested, call.connected)
    if (
        not call.caller.is_test
        and call.connection is not None
        and call.connected not in (None, call.provider)
    ):
        call.provider, call.model, call.instead, call.unroutable = await _reroute(
            call.application, call.connection, call.requested, call.provider, call.model
        )
    call.flat = pipeline.flattened(payload["messages"])

    call.external = _customer(call.request, payload)
    call.consent = (
        call.request.headers.get("x-sentrara-consent") or ""
    ).strip().lower() == "training"
    session_header = call.request.headers.get("x-sentrara-session")
    call.end_session = _identifier(session_header, "x-sentrara-session") if session_header else None


async def _limits(call: _Call) -> None:
    caller, settings = call.caller, call.settings
    # The key's rate first: every refusal below writes a record, and a flood
    # of them should be throttled like any other traffic.
    try:
        await enforce_rate_limit(caller)
    except RateLimited as exc:
        raise await call.refuse(exc) from None

    if len(call.raw) > settings.large_request_bytes:
        # Few at a time per key: one large request costs a hundred small ones.
        try:
            await admission.take_large(caller.key_id, call.call_id, settings.large_requests_per_key)
        except RateLimited as exc:
            raise await call.refuse(exc) from None
        call.held.releases.append(lambda: admission.give_back_large(caller.key_id, call.call_id))

    # A route that could not be resolved is refused for that reason in
    # `_allowance`; the allowlist judges only a route the call could take.
    if call.unroutable is None and not _allowed(call.application, call.provider, call.model):
        raise await call.refuse(ModelNotAllowed(call.requested))
    call.payload["model"] = call.model
    call.removed = strip_unsupported(call.payload, call.provider)

    if call.external is None and call.application.require_customer_id:
        raise await call.refuse(CustomerRequired())


async def _customer_state(call: _Call) -> None:
    # The request's own connection goes back to the pool before anything slow or
    # anything that takes a second connection (the customer upsert, the
    # detectors, the provider): holding it, twenty concurrent calls each waiting
    # for a second one exhausted the pool and stalled every call for 30 s.
    await call.session.commit()
    if call.external is None:
        return
    end_user = await customers.resolve(call.application, call.external, consent=call.consent)
    call.end_user = end_user
    # Before any replay: a stored answer is not served to a suspended customer.
    if until := customers.suspended_until(end_user):
        by = end_user.suspended_by_policy_id
        raise await call.refuse(
            CustomerSuspended(until),
            {
                "suspension": {
                    "until": until.isoformat(),
                    "policy_id": str(by) if by else None,
                    "reason": end_user.suspension_reason,
                }
            },
        )


async def _replay(call: _Call) -> JSONResponse | None:
    call.idempotency_key = call.request.headers.get("idempotency-key")
    if not call.idempotency_key:
        return None
    stored = await idempotency.lookup(call.application.id, call.external, call.idempotency_key)
    if not stored:
        return None
    if stored.fingerprint != call.fingerprint:
        raise await call.refuse(IdempotencyKeyReused())
    if stored.pending:
        raise await call.refuse(IdempotencyInProgress())
    # The original call's id and outcome: a replay is not a new call.
    replayed = {
        "x-sentrara-call-id": stored.call_id,
        "x-sentrara-outcome": stored.outcome,
        "x-sentrara-replayed": "true",
    }
    if stored.body is None:
        blocked = PolicyBlocked(stored.blocked_message)
        blocked.response_headers = replayed
        raise blocked
    return JSONResponse(
        content=stored.body, headers={**replayed, "x-request-id": request_id_var.get()}
    )


async def _claim(call: _Call) -> bool:
    """Hold the retry key for this call until it settles; False if another
    attempt holds it. Freed with whatever else the call holds, unless settled."""
    if not call.idempotency_key:
        return True
    held = await idempotency.claim(
        call.application.id,
        call.external,
        call.idempotency_key,
        fingerprint=call.fingerprint,
        call_id=call.call_id,
    )
    if held is None:
        return False
    call.held.releases.append(lambda: idempotency.release(held))
    return True


async def _allowance(call: _Call) -> None:
    try:
        if call.external is not None and call.end_user is not None:
            await customers.check_rate(call.application, call.external)
            call.allowance = await customers.allowance(
                call.session, call.application, call.end_user, is_test=call.caller.is_test
            )
            if call.allowance.exhausted:
                raise AllowanceExhausted(
                    call.allowance.resets_on.isoformat(),
                    retry_after_s=customers.seconds_until(call.allowance.resets_on),
                )
        await pipeline.assert_within_budget(call.session, call.application)
    except (RateLimited, AllowanceExhausted, SpendCapReached) as exc:
        raise await call.refuse(exc) from None

    # Test keys never reach a real provider, whatever is configured, and the
    # demo model needs no key. Anything else needs this provider connected.
    if not call.caller.is_test and call.connected is not call.provider:
        raise await call.refuse(
            call.unroutable or NoProviderConfigured(call.provider.id, instead=call.instead)
        )


async def _reserve(call: _Call) -> None:
    """Before any scanning: the prompt's estimate and the answer cap are set aside
    against what is left, so parallel or very large calls cannot overshoot."""
    if call.end_user is None or call.allowance is None or call.allowance.limit is None:
        return
    settings = call.settings
    try:
        reservation = await customers.reserve(
            call.session,
            call.application,
            call.end_user,
            is_test=call.caller.is_test,
            call_id=call.call_id,
            prompt_tokens=optimise.estimate_prompt_tokens(call.payload),
            answer_cap=optimise.answer_ceiling(
                call.payload, call.application, settings.default_answer_cap_tokens
            ),
            floor=settings.min_answer_cap_tokens,
            ttl_s=settings.allowance_reservation_ttl_s,
        )
    except AllowanceExhausted as exc:
        raise await call.refuse(exc, {"reservation": "did_not_fit"}) from None
    call.reservation = reservation
    if reservation is not None:
        call.held.releases.append(lambda: customers.release_reservation(reservation))


async def _inspect(call: _Call) -> None:
    payload, caller, application, end_user = (
        call.payload,
        call.caller,
        call.application,
        call.end_user,
    )
    call.wants_stream = bool(payload.get("stream"))
    # Ask for usage on streams so tokens are measured, unless the caller chose.
    if call.wants_stream and "stream_options" not in payload:
        payload["stream_options"] = {"include_usage": True}

    models = (call.requested, call.model)
    focus = pipeline.newest_customer_message(payload["messages"], call.flat)
    await call.session.commit()
    inspection = await pipeline.inspect(
        call.session,
        application,
        call.flat,
        models=models,
        customer=call.external,
        focus=focus,
        is_test=caller.is_test,
        documents=tuple(d["text"] for d in call.grounding),
        since=end_user.history_since if end_user else None,
        end_user_id=end_user.id if end_user else None,
    )

    training = (
        caller.organization.training_enabled
        and call.consent
        and not caller.is_test
        and end_user is not None
        and end_user.consent_withdrawn_at is None
        and sampler_ready()
        and not await privacy.request_open(call.session, application.id, end_user.external_id)
    )
    # Before a proposal or suspension (their own transactions) and the provider.
    await call.session.commit()
    call.context = pipeline.Context(
        call_id=call.call_id,
        application=application,
        api_key_id=caller.key_id,
        is_test=caller.is_test,
        provider=mock.MOCK if caller.is_test else call.provider,
        model=call.model,
        prompt_text=call.flat.text,
        started=call.started,
        inspection=inspection,
        models=models,
        end_user=call.external,
        end_user_id=end_user.id if end_user else None,
        consent_training=call.consent,
        end_session=call.end_session,
        idempotency_key=call.idempotency_key,
        stripped=call.removed,
        context_meta=call.context_meta,
        grounding=call.grounding,
        focus=focus,
        training=training,
        reservation=call.reservation,
    )


async def _blocked(call: _Call) -> AppError:
    context, end_user = call.ctx, call.end_user
    verdict = context.inspection.verdict
    suspension: dict[str, Any] | None = None
    proposed: dict[str, Any] | None = None
    if verdict.suspend_hours and end_user is not None and verdict.suspended_by:
        policy_id, policy_name = verdict.suspended_by
        rule = verdict.suspend_rule
        if rule is not None and rule.confirm:
            proposed = await _propose(context, end_user, verdict, rule)
        else:
            until = await customers.suspend_by_policy(
                end_user,
                hours=verdict.suspend_hours,
                policy_id=policy_id,
                policy_name=policy_name,
            )
            suspension = {
                "until": until.isoformat(),
                "policy_id": policy_id,
                "policy": policy_name,
            }
    await pipeline.record(
        context, call.capture, blocked=True, suspension=suspension, proposed=proposed
    )
    sampler.schedule(context, Outcome.BLOCKED)
    if call.idempotency_key:
        await idempotency.remember(
            call.application.id,
            call.external,
            call.idempotency_key,
            fingerprint=call.fingerprint,
            call_id=call.call_id,
            outcome=Outcome.BLOCKED,
            blocked_message=verdict.message,
        )
    return _tag(PolicyBlocked(verdict.message), call.call_id, Outcome.BLOCKED)


def _prepare(call: _Call) -> None:
    """The redactions, then the optimisations, on what is about to be forwarded.
    Each optimisation is the application's to switch off."""
    context, payload, application = call.ctx, call.payload, call.application
    verdict = context.inspection.verdict
    if spans := verdict.redact.get("prompt"):
        context.request_redactions = pipeline.redact_messages(payload["messages"], call.flat, spans)
        context.redacted_types = pipeline.redacted_types(spans)
    call.request_message = verdict.message if context.request_redactions else None

    messages: list[dict[str, Any]] = payload["messages"]
    if application.trim_history:
        context.trimmed_chars = optimise.trim_history(messages, application.history_token_budget)
    if application.dedupe_documents and call.grounding:
        context.deduped_chars = optimise.dedupe_passages(
            messages, [d["text"] for d in call.grounding]
        )
    if application.cap_answer_length:
        context.capped = optimise.cap_answer(payload, application.max_answer_tokens)
    if verdict.cap_tokens:
        # A policy's cap lowers the ceiling further; it never raises it.
        optimise.cap_answer(payload, verdict.cap_tokens)
    if application.default_reasoning_effort:
        context.reasoning_set = optimise.default_reasoning(payload, call.model)
    context.forwarded = messages


async def _from_cache(call: _Call) -> JSONResponse | None:
    """Only an exact repeat, only for this application and key mode, and never
    for a prompt with personal data or a secret in it or one a policy touched."""
    context, application = call.ctx, call.application
    if not application.cache_enabled or call.wants_stream:
        return None
    inspection = context.inspection
    if (
        _sensitive(inspection.assessment.tally())
        or inspection.verdict.outcome != Outcome.ALLOWED
        or context.request_redactions
    ):
        call.cache_state = "bypass"
        return None
    call.cache_key = optimise.cache_key(
        application_id=application.id,
        is_test=call.caller.is_test,
        model=call.model,
        payload=call.payload,
        documents=(call.context_meta or {}).get("sha256", ""),
    )
    call.cache_state = "miss"
    if (entry := await _cached(application.id, call.cache_key)) is not None:
        hit = await _serve_cached(context, entry, call.allowance)
        if hit is not None:
            return hit
        # A policy changed since it was stored: the stored answer no
        # longer passes, so it goes and the provider is asked again.
        await _forget(call.cache_key)
    return None


def _credentials(call: _Call) -> None:
    if call.caller.is_test or call.provider.simulated:
        # The traffic simulator steers the demo model the way tests steer the mock.
        call.api_key, call.http = "mock", mock.client()
        call.steer = mock.steering(call.request.headers)
    elif call.connection is not None:
        call.api_key = pipeline.unseal_key(call.connection)
    else:  # refused above; here only so the type is narrowed
        raise NoProviderConfigured(call.provider.id)
    # The traffic simulator pauses while a real provider is answering someone.
    call.real = not (call.caller.is_test or call.provider.simulated)


async def _complete(call: _Call) -> JSONResponse:
    context, capture = call.ctx, call.capture
    try:
        body = await upstream.complete(
            context.provider,
            call.api_key,
            call.payload,
            capture,
            http=call.http,
            extra_headers=call.steer,
        )
    except AppError as exc:
        # A failed call is still a call this application made, and its id
        # goes back with the provider's error.
        failed = await pipeline.record(context, capture)
        raise _tag(exc, call.call_id, failed.outcome) from None
    finally:
        if call.real:
            await real_calls.end(call.call_id)
    reviewed = await pipeline.review(context, capture)
    acted, response_redactions = pipeline.apply_to_body(body, reviewed)
    result = await pipeline.record(
        context,
        capture,
        reviewed=reviewed,
        acted=acted,
        response_redactions=response_redactions,
    )
    if not result.queued:
        # Its record did not land: this answer is not handed over, and the
        # next call is unaffected unless Redis is really down.
        raise await _unrecorded(call.application, call.caller.is_test, call.call_id)
    await _store_if_cacheable(call, body, result, reviewed)
    if acted != Outcome.BLOCKED:
        # After the answer is settled; the check runs once it has gone.
        groundedness.schedule(context, capture.text)
    sampler.schedule(context, result.outcome, capture.text, reviewed.assessment)
    if call.idempotency_key:
        await idempotency.remember(
            call.application.id,
            call.external,
            call.idempotency_key,
            fingerprint=call.fingerprint,
            call_id=context.call_id,
            outcome=result.outcome,
            body=body,
        )
    message = reviewed.acting.message if acted != Outcome.ALLOWED else call.request_message
    headers = _headers(
        context,
        result.outcome,
        result.redactions,
        call.allowance,
        spent=capture.tokens_in + capture.tokens_out,
        message=message,
    )
    if call.cache_state:
        headers["x-sentrara-cache"] = call.cache_state
    return JSONResponse(content=body, headers=headers)


async def _store_if_cacheable(
    call: _Call, body: dict[str, Any], result: pipeline.Recorded, reviewed: pipeline.Review
) -> None:
    capture = call.capture
    if (
        call.cache_key is not None
        and result.status == "ok"
        and result.outcome == Outcome.ALLOWED
        and capture.finish_reason == "stop"
        and not capture.tool_calls
        and not _sensitive(reviewed.findings)
    ):
        await _store(
            call.application.id,
            call.cache_key,
            {
                "body": body,
                "text": capture.text,
                "tokens": capture.tokens_in + capture.tokens_out,
                "cost_usd": str(result.cost_usd or 0),
            },
        )


async def _settle(call: _Call, guard: StreamGuard) -> None:
    """What a stream leaves behind once it has ended, however it ended."""
    context, capture = call.ctx, call.capture
    if call.real:
        await real_calls.end(call.call_id)
    acted = (
        Outcome.BLOCKED
        if guard.blocked
        else Outcome.REDACTED
        if guard.redactions
        else Outcome.ALLOWED
    )
    recorded = await pipeline.record(
        context, capture, acted=acted, response_redactions=guard.redactions
    )
    if call.idempotency_key and recorded.queued and (guard.blocked or guard.finish_reason):
        await idempotency.remember(
            call.application.id,
            call.external,
            call.idempotency_key,
            fingerprint=call.fingerprint,
            call_id=context.call_id,
            outcome=recorded.outcome,
            body=None
            if guard.blocked
            else guard.answer(
                {
                    "prompt_tokens": capture.tokens_in,
                    "completion_tokens": capture.tokens_out,
                    "total_tokens": capture.tokens_in + capture.tokens_out,
                }
            ),
            blocked_message=guard.message,
        )
    if not guard.blocked:
        groundedness.schedule(context, capture.text)
    if recorded.queued and recorded.review is not None:
        sampler.schedule(
            context,
            recorded.outcome,
            capture.text,
            recorded.review.assessment,
        )
    if guard.first_text_ms is not None:
        logger.info(
            "stream released",
            extra={
                "call_id": str(context.call_id),
                "upstream_ttft_ms": round(capture.ttft_ms or 0, 1),
                "released_ttft_ms": round(guard.first_text_ms, 1),
            },
        )


async def _stream(call: _Call) -> StreamingResponse:
    context = call.ctx
    guard = StreamGuard(
        upstream.stream(
            context.provider,
            call.api_key,
            call.payload,
            call.capture,
            http=call.http,
            extra_headers=call.steer,
        ),
        window=call.application.stream_window_chars,
        judge=pipeline.window_judge(context),
    )

    async def finish() -> None:
        try:
            await _settle(call, guard)
        finally:
            await call.held.free()

    # A stream's headers go before its answer exists, so they describe the
    # request; a block part-way ends it with `content_filter`.
    request_outcome = (
        Outcome.REDACTED
        if context.request_redactions
        else Outcome.FLAGGED
        if context.inspection.verdict.outcome == Outcome.FLAGGED
        else Outcome.ALLOWED
    )
    relay = Relay(guard.run(), finish, complete=call.idempotency_key is not None)
    # The relay's end frees what the call holds, however the stream ends.
    call.held.by_stream = True
    # Blocks until the first frame or the provider's rejection, so a rejection
    # still has a status code, and the call id, to be returned with.
    try:
        await relay.start()
    except AppError as exc:
        if call.real:
            await real_calls.end(call.call_id)
        raise _tag(exc, call.call_id, request_outcome) from None
    return StreamingResponse(
        relay.body(),
        media_type="text/event-stream",
        headers={
            **_headers(
                context,
                request_outcome,
                context.request_redactions,
                call.allowance,
                message=call.request_message,
            ),
            "cache-control": "no-cache",
            # Nginx and friends buffer SSE by default.
            "x-accel-buffering": "no",
        },
    )


async def _propose(
    context: pipeline.Context,
    end_user: EndUser,
    verdict: governance.Verdict,
    rule: Rule,
) -> dict[str, Any] | None:
    """The block that reached a confirm rule's count: a proposal in the review
    queue, never a suspension. A failure is logged and the block stands."""
    assert verdict.suspended_by is not None
    policy_id, policy_name = verdict.suspended_by
    counted: list[str] = []
    if isinstance(rule.when, HistoryCondition):
        counted = context.inspection.counted.calls.get(policy_id, {}).get(
            history_key(rule.when.outcome, rule.when.within_hours), []
        )
    try:
        item_id, opened = await review.propose(
            application=context.application,
            customer=end_user,
            policy=(policy_id, policy_name),
            version=verdict.suspend_version,
            rule=rule,
            call_id=context.call_id,
            counted=counted,
            detectors=review.detectors_that_found(context.inspection.assessment.detectors_json()),
            is_test=context.is_test,
            demo=context.provider.id == DEMO.id,
        )
    except Exception:
        logger.exception("could not propose a suspension", extra={"call_id": str(context.call_id)})
        return None
    return {"review_item_id": str(item_id), "policy_id": policy_id, "opened": opened}


async def _serve_cached(
    context: pipeline.Context, entry: dict[str, Any], allowance: customers.Allowance | None
) -> JSONResponse | None:
    """Answer from the cache if the stored answer still passes today's policies; it
    costs nothing and uses no allowance."""
    capture = upstream.Capture(text=str(entry.get("text") or ""), finish_reason="stop")
    reviewed = await pipeline.review(context, capture)
    if reviewed.acting.outcome != Outcome.ALLOWED or _sensitive(reviewed.findings):
        return None
    context.cache_saved = (
        int(entry.get("tokens") or 0),
        Decimal(str(entry.get("cost_usd") or 0)),
    )
    result = await pipeline.record(context, capture, reviewed=reviewed, acted=Outcome.ALLOWED)
    if not result.queued:
        raise await _unrecorded(context.application, context.is_test, context.call_id)
    body = dict(entry["body"])
    body["usage"] = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    headers = _headers(context, result.outcome, result.redactions, allowance)
    headers["x-sentrara-cache"] = "hit"
    return JSONResponse(content=body, headers=headers)
