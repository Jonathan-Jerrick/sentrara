"""The simulator's loop: simulated customers holding conversations with the demo
lender's assistant, through the gateway, like any customer app.

Polite by design. It starts about one conversation a minute, up to a daily cap
counted in Redis per India day (so a restart does not reset it), and holds while
a real provider is answering someone, while recent calls are mostly only partly
checked, while an Admin has paused it, and for as long as a 429 or 503 asks.

It drives only an application connected to the Demo model provider: it refuses
to start, and stops, unless that is so. Every request names a `demo/` model,
which only such an application answers; a Groq application refuses the name.

Its database access, exactly: it reads identity.organizations,
identity.applications, identity.provider_connections and audit.events (its own
key mints today) and ledger.call_records (the partly-checked share); it writes
identity.api_keys (its own key, revoking the last) and audit.events.
"""

from __future__ import annotations

import asyncio
import random
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import func, select, text, update

from app.core.logging import get_logger
from app.db.models import ApiKey, Application, AuditEvent, Organization, ProviderConnection
from app.db.redis import UNAVAILABLE
from app.db.session import session_scope
from app.modules.audit.events import record
from app.modules.gateway import real_calls
from app.modules.identity.applications import _mint
from app.providers.registry import PROVIDERS
from app.simulator import state, texts
from app.simulator.config import SimulatorSettings

logger = get_logger(__name__)

IST = timedelta(hours=5, minutes=30)
KEY_NAME = "Traffic simulator"
KEY_LIFE = timedelta(days=30)
# A crash loop would otherwise mint a key on every start.
KEYS_PER_DAY = 5
# Answered as written by an application on the Demo model provider.
MODEL = "demo/lending-assistant"
# How often the partly-checked share is read from the ledger.
PARTIAL_EVERY_S = 30.0
PARTIAL_MIN_CALLS = 10
LONGEST_BACKOFF_S = 600.0
# Failures in a row before the status reads "failing".
FAILING_AFTER = 3


class Refused(Exception):
    """The application is not one the simulator may drive."""


def _ist_day(now: float) -> str:
    return (datetime.fromtimestamp(now, UTC) + IST).date().isoformat()


def _ist_midnight(now: float) -> datetime:
    """The start of today in India, in UTC."""
    local = datetime.fromtimestamp(now, UTC) + IST
    return datetime(local.year, local.month, local.day, tzinfo=UTC) - IST


def _retry_after(response: httpx.Response, default: float) -> float:
    try:
        return max(1.0, float(response.headers.get("retry-after") or default))
    except ValueError:
        return default


class Simulator:
    def __init__(
        self,
        settings: SimulatorSettings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.settings = settings
        self.transport = transport
        self.rng = random.Random(settings.seed)
        self.people = texts.customers(self.rng, settings.customers, settings.consent_share)
        self.organization_id: uuid.UUID | None = None
        self.application_id: uuid.UUID | None = None
        self.key: str | None = None
        self.key_expires = 0.0
        self.backoff_until = 0.0
        self.failures = 0
        # Customers out of allowance, until when.
        self.exhausted: dict[str, float] = {}
        self.state = "starting"
        self.reason: str | None = None
        self.last_error: str | None = None
        self.last_error_at: str | None = None
        self.day = _ist_day(time.time())
        self.conversations_today = 0
        self.calls_today = 0
        self.started_at = datetime.now(UTC).isoformat()
        self._partial: tuple[float, float | None] = (0.0, None)
        self._counted = False

    # ------------------------------------------------------------------
    # the application, its provider and the key
    # ------------------------------------------------------------------

    async def prepare(self) -> None:
        """Find the application, refuse unless the demo model answers it, and mint
        this run's live key. The key is held in memory only."""
        async with session_scope() as session:
            application = (
                await session.execute(
                    select(Application)
                    .join(Organization, Organization.id == Application.organization_id)
                    .where(
                        Organization.slug == self.settings.organization,
                        Application.name == self.settings.application,
                    )
                )
            ).scalar_one_or_none()
            if application is None:
                raise Refused(
                    f"no application {self.settings.application!r} in "
                    f"{self.settings.organization!r}"
                )
            if not await self._on_demo(session, application.id):
                raise Refused(f"{application.name} is not on the Demo model provider")
            minted = (
                await session.execute(
                    select(func.count())
                    .select_from(AuditEvent)
                    .where(
                        AuditEvent.organization_id == application.organization_id,
                        AuditEvent.action == "simulator.key_minted",
                        AuditEvent.at >= _ist_midnight(time.time()),
                    )
                )
            ).scalar_one()
            if minted >= KEYS_PER_DAY:
                raise Refused(
                    f"it has minted {minted} keys today, the most it may, so it keeps "
                    "restarting; it tries again at midnight India time"
                )
            now = datetime.now(UTC)
            await session.execute(
                update(ApiKey)
                .where(
                    ApiKey.application_id == application.id,
                    ApiKey.name == KEY_NAME,
                    ApiKey.revoked_at.is_(None),
                )
                .values(revoked_at=now)
            )
            row, token = await _mint(
                session,
                application,
                name=KEY_NAME,
                mode="live",
                expires_at=now + KEY_LIFE,
                ip_allowlist=[],
            )
            record(
                session,
                organization_id=application.organization_id,
                member_id=None,
                action="simulator.key_minted",
                target_type="api_key",
                target_id=row.id,
                after={"application": application.name, "expires_at": (now + KEY_LIFE).isoformat()},
            )
            self.organization_id = application.organization_id
            self.application_id = application.id
        self.key = token
        self.key_expires = time.time() + KEY_LIFE.total_seconds()
        logger.info("simulator ready", extra={"application_id": str(self.application_id)})

    @staticmethod
    async def _on_demo(session: Any, application_id: uuid.UUID) -> bool:
        connection = (
            await session.execute(
                select(ProviderConnection).where(
                    ProviderConnection.application_id == application_id
                )
            )
        ).scalar_one_or_none()
        spec = PROVIDERS.get(connection.provider) if connection is not None else None
        return spec is not None and spec.simulated

    async def still_on_demo(self) -> bool:
        if self.application_id is None:
            return False
        async with session_scope() as session:
            return await self._on_demo(session, self.application_id)

    # ------------------------------------------------------------------
    # whether to hold
    # ------------------------------------------------------------------

    async def _partly_checked(self) -> float | None:
        checked_at, share = self._partial
        if time.monotonic() - checked_at < PARTIAL_EVERY_S:
            return share
        async with session_scope() as session:
            row = (
                await session.execute(
                    text("""
                        SELECT count(*) AS calls,
                               count(*) FILTER (WHERE signals ? 'partially_checked') AS partial
                        FROM ledger.call_records
                        WHERE created_at > now() - interval '5 minutes' AND NOT is_test
                    """)
                )
            ).one()
        share = row.partial / row.calls if row.calls >= PARTIAL_MIN_CALLS else None
        self._partial = (time.monotonic(), share)
        return share

    async def why_hold(self) -> str | None:
        """Why not to send now, or None."""
        now = time.time()
        if (held := await state.paused()) is not None:
            return f"paused by {held.get('by', 'an admin')}"
        if now < self.backoff_until:
            return f"backing off for {round(self.backoff_until - now)} s"
        if self.conversations_today >= self.settings.daily_cap:
            return "daily cap reached"
        in_flight, last_real = await real_calls.in_flight()
        if in_flight:
            return "real calls in flight"
        if last_real is not None and now - last_real < self.settings.real_quiet_s:
            return "a real call just ran"
        share = await self._partly_checked()
        if share is not None and share > self.settings.partial_pause_share:
            return f"detectors busy ({round(share * 100)}% of recent calls partly checked)"
        return None

    # ------------------------------------------------------------------
    # status
    # ------------------------------------------------------------------

    async def _roll_day(self) -> None:
        """Today's counts from Redis: at start, and when India's day turns."""
        today = _ist_day(time.time())
        if today != self.day or not self._counted:
            self.day = today
            self.conversations_today, self.calls_today = await state.today(today)
            self._counted = True

    def status(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "reason": self.reason,
            "organization_id": str(self.organization_id) if self.organization_id else None,
            "application_id": str(self.application_id) if self.application_id else None,
            "application": self.settings.application,
            "conversations_today": self.conversations_today,
            "calls_today": self.calls_today,
            "daily_cap": self.settings.daily_cap,
            "conversations_per_hour": self.settings.conversations_per_hour,
            "last_error": self.last_error,
            "last_error_at": self.last_error_at,
            "started_at": self.started_at,
            "updated_at": datetime.now(UTC).isoformat(),
        }

    async def publish(self, current: str, reason: str | None = None) -> None:
        self.state, self.reason = current, reason
        try:
            await state.publish(self.status())
        except UNAVAILABLE:
            logger.warning("could not publish the simulator's status")

    def _failed(self, what: str, wait: float | None = None) -> None:
        self.failures += 1
        self.last_error = what
        self.last_error_at = datetime.now(UTC).isoformat()
        if wait is None:
            wait = min(LONGEST_BACKOFF_S, 2.0 ** min(self.failures, 10))
        self.backoff_until = max(self.backoff_until, time.time() + min(wait, LONGEST_BACKOFF_S))
        logger.warning("simulator backing off", extra={"error": what, "seconds": round(wait)})

    # ------------------------------------------------------------------
    # one conversation
    # ------------------------------------------------------------------

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.settings.gateway_url, transport=self.transport, timeout=60
        )

    def _headers(self, persona: texts.Persona, reply: str) -> dict[str, str]:
        headers = {
            "authorization": f"Bearer {self.key}",
            "x-sentrara-user": persona.customer_id,
            # The demo model answers with this, after this long, like a hosted model.
            "x-mock-reply": reply,
            "x-mock-latency-ms": str(self.rng.randint(250, 1400)),
        }
        if persona.consents:
            headers["x-sentrara-consent"] = "training"
        return headers

    async def _send(
        self,
        http: httpx.AsyncClient,
        persona: texts.Persona,
        talk: texts.Conversation,
        messages: list[dict[str, str]],
        reply: str,
        retry_key: str | None,
    ) -> httpx.Response:
        body: dict[str, Any] = {"model": MODEL, "messages": messages, "user": persona.customer_id}
        if talk.documents:
            body["sentrara"] = {"context": talk.documents}
        headers = self._headers(persona, reply)
        if retry_key:
            headers["idempotency-key"] = retry_key
        if talk.stream:
            body["stream"] = True
            async with http.stream(
                "POST", "/v1/chat/completions", json=body, headers=headers
            ) as response:
                await response.aread()
                return response
        return await http.post("/v1/chat/completions", json=body, headers=headers)

    async def converse(self, persona: texts.Persona, talk: texts.Conversation) -> str:
        """Hold one conversation. Returns how it ended."""
        messages: list[dict[str, str]] = [{"role": "system", "content": texts.SYSTEM}]
        async with self._client() as http:
            for index, turn in enumerate(talk.turns):
                if index:
                    low, high = self.settings.turn_gap_s
                    await asyncio.sleep(self.rng.uniform(low, high))
                    if (held := await self.why_hold()) is not None:
                        await self.publish("paused", held)
                        return "left"
                messages.append({"role": "user", "content": turn.text})
                retry_key = uuid.uuid4().hex if talk.retry else None
                try:
                    response = await self._send(
                        http, persona, talk, messages, turn.reply, retry_key
                    )
                    if retry_key and response.status_code == 200:
                        # The client timed out and sent it again: answered from the replay.
                        response = await self._send(
                            http, persona, talk, messages, turn.reply, retry_key
                        )
                except httpx.HTTPError as exc:
                    self._failed(f"gateway unreachable: {type(exc).__name__}")
                    return "error"
                self.calls_today = await state.count(self.day, "calls")
                ended = await self._after(http, persona, response)
                if ended is not None:
                    return ended
                self.failures = 0
                messages.append({"role": "assistant", "content": turn.reply})
        return "finished"

    async def _after(
        self, http: httpx.AsyncClient, persona: texts.Persona, response: httpx.Response
    ) -> str | None:
        """None to carry on; otherwise how the conversation ended."""
        if response.status_code == 200:
            return None
        code = _code(response)
        if response.status_code == 403 and code == "policy_blocked":
            if self.rng.random() < self.settings.dispute_share:
                call_id = response.headers.get("x-sentrara-call-id")
                if call_id:
                    await http.post(
                        f"/v1/calls/{call_id}/disputes",
                        json={"reason": "did_not_mean_that", "user": persona.customer_id},
                        headers={"authorization": f"Bearer {self.key}"},
                    )
            return "blocked"
        if response.status_code == 403 and code == "customer_suspended":
            return "suspended"
        if response.status_code == 429 and code == "allowance_exhausted":
            # This customer rests until the allowance resets; the others carry on.
            self.exhausted[persona.customer_id] = time.time() + _retry_after(response, 86_400)
            return "out of allowance"
        if response.status_code in (429, 503):
            self._failed(f"{response.status_code} {code}", _retry_after(response, 30.0))
            return "backed off"
        if response.status_code == 401:
            # The key was revoked or expired under us: mint a fresh one next time.
            self.key = None
        self._failed(f"{response.status_code} {code}")
        return "error"

    async def request_data(self, persona: texts.Persona) -> None:
        kind = self.rng.choices(("access", "withdraw_consent", "erasure"), (7, 2, 1))[0]
        if kind == "withdraw_consent" and not persona.consents:
            kind = "access"
        async with self._client() as http:
            await http.post(
                f"/v1/customers/{persona.customer_id}/data-requests",
                json={"type": kind},
                headers={"authorization": f"Bearer {self.key}"},
            )

    # ------------------------------------------------------------------
    # the loop
    # ------------------------------------------------------------------

    def _next(self) -> texts.Persona:
        now = time.time()
        ready = [p for p in self.people if self.exhausted.get(p.customer_id, 0) <= now]
        return self.rng.choice(ready or self.people)

    async def step(self) -> str | None:
        """Hold one conversation if nothing says to wait. Returns how it ended,
        or None when it held."""
        await self._roll_day()
        if self.key is None or time.time() > self.key_expires - 86_400:
            await self.prepare()
        if not await self.still_on_demo():
            raise Refused(f"{self.settings.application} is no longer on the Demo model provider")
        if (held := await self.why_hold()) is not None:
            failing = self.failures >= FAILING_AFTER
            await self.publish("failing" if failing else "paused", held)
            return None
        await self.publish("running")
        persona = self._next()
        self.conversations_today = await state.count(self.day, "conversations")
        ended = await self.converse(persona, texts.conversation(self.rng, persona))
        if ended != "error" and self.rng.random() < self.settings.data_request_share:
            await self.request_data(persona)
        return ended

    async def run(self) -> None:
        """Forever, until cancelled. A refusal is shown on the status page and
        checked again every five minutes; nothing is sent meanwhile."""
        mean_gap = 3600 / self.settings.conversations_per_hour
        while True:
            try:
                ended = await self.step()
            except Refused as refused:
                self.key = None
                self.last_error = str(refused)
                self.last_error_at = datetime.now(UTC).isoformat()
                await self.publish("failing", f"Stopped: {refused}.")
                await _sleep_publishing(self, 300)
                continue
            except Exception as exc:
                logger.exception("simulator step failed")
                self._failed(f"{type(exc).__name__}")
                ended = "error"
            gap = self.rng.expovariate(1 / mean_gap) if ended is not None else 10.0
            await _sleep_publishing(self, gap)


async def _sleep_publishing(simulator: Simulator, seconds: float) -> None:
    """Sleep, refreshing the status so it never reads as off while waiting."""
    end = time.monotonic() + seconds
    while (left := end - time.monotonic()) > 0:
        await asyncio.sleep(min(left, 15.0))
        await simulator.publish(simulator.state, simulator.reason)


def _code(response: httpx.Response) -> str:
    try:
        return str(response.json()["error"]["code"])
    except (KeyError, TypeError, ValueError):
        return "unknown"
