"""Streaming a response without losing the record of it.

The obvious way to write this is an async generator that forwards chunks and
records in a ``finally``. It does not work, and the reason is worth stating
because the failure is silent.

``StreamingResponse`` iterates the body generator and awaits ``send`` for each
chunk. When the client hangs up, the failure surfaces on that ``send``: an
``OSError`` under ASGI 2.4, or a cancellation of the enclosing scope under the
older path. Either way the exception is raised at the ``send`` rather than
inside the generator, so the generator sits suspended at its ``yield``. Its
``finally`` runs whenever the garbage collector gets to it, which is an
unbounded delay. The inner upstream generator is never closed at all, so its
own ``finally``, the one that stamps how long upstream took, never runs. The
record eventually arrives claiming the gateway added two seconds of overhead to
a call it forwarded in one millisecond.

So the read is not in a generator. It is a task, and the task owns the record.
The task ends when upstream ends, when upstream fails, or when nobody is
draining what it produces. Each of those is deterministic, and none of them
wait on Python deciding to finalise anything.

The queue is small on purpose. A proxy that buffers a whole response ahead of
its reader has stopped streaming and started downloading. Backpressure keeps
the two in step, and it doubles as the signal that the reader has gone.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Callable
from contextlib import aclosing
from dataclasses import dataclass

from app.core.logging import get_logger

logger = get_logger(__name__)

# Chunks the reader may fall behind by before backpressure applies.
_QUEUE_CHUNKS = 32

# How long a full queue is tolerated before the consumer is presumed gone. A
# live SSE reader drains continuously, so reaching this means the socket is
# dead in a way nothing else has reported yet. Long enough to survive a stalled
# reader on a bad network; short enough that an abandoned call is recorded while
# anyone still cares.
_ABANDON_S = 5.0

# Strong references to running relays. Without them the event loop is the only
# holder, so a task can be collected mid-flight. That loses records under load
# and never in a test.
_running: set[asyncio.Task[None]] = set()


@dataclass(frozen=True)
class _End:
    """The last item in the queue. Carries the failure, if there was one."""

    error: BaseException | None = None


class Relay:
    """Forwards an upstream byte stream to a client, and records it either way.

    ``source`` is consumed exactly once. ``finish`` is awaited exactly once,
    after the read has ended for any reason. With ``complete``, a reader that
    leaves does not stop the read: the answer is finished and recorded, so a
    retry of the same call can be given it instead of paying for another.
    """

    def __init__(
        self,
        source: AsyncGenerator[bytes, None],
        finish: Callable[[], Awaitable[None]],
        *,
        complete: bool = False,
    ) -> None:
        self._source = source
        self._finish = finish
        self._complete = complete
        self._queue: asyncio.Queue[bytes | _End] = asyncio.Queue(maxsize=_QUEUE_CHUNKS)
        self._gone = asyncio.Event()
        self._task: asyncio.Task[None] | None = None
        self._head: bytes | _End | None = None

    async def start(self) -> None:
        """Begin reading, and block until the first chunk or the first failure.

        Waiting for that first item is what lets an upstream rejection become a
        real HTTP status. ``StreamingResponse`` sends its head before it asks
        for a single byte, so once the response has begun the status is spent
        and a provider's 404 can only be expressed as a body that stops. Holding
        here costs the time upstream took to produce its first token, which the
        caller was going to wait for anyway, and buys an error an SDK can raise
        properly.
        """
        self._task = asyncio.create_task(self._pump(), name="relay")
        _running.add(self._task)
        self._task.add_done_callback(_running.discard)

        self._head = await self._queue.get()
        if isinstance(self._head, _End) and self._head.error is not None:
            # The pump is already inside its `finally`; waiting for it means the
            # call is recorded before the error reaches the client, so a failed
            # call is never a missing one.
            with contextlib.suppress(BaseException):
                await self._task
            raise self._head.error

    async def body(self) -> AsyncIterator[bytes]:
        """The response body. Safe to abandon at any point."""
        try:
            item = self._head
            self._head = None
            while item is not None:
                if isinstance(item, _End):
                    if item.error is not None:
                        # The head is long gone; there is no status left to set.
                        # Ending the stream is the only signal available, and
                        # the record already carries what happened.
                        logger.warning(
                            "stream ended early", extra={"detail": type(item.error).__name__}
                        )
                    return
                yield item
                item = await self._queue.get()
        finally:
            # Best effort, and only an optimisation: it turns a disconnect that
            # Starlette does happen to surface into an immediate stop instead of
            # waiting out the abandonment timeout. Setting an event cannot fail
            # and cannot block, so it is safe even mid-cancellation.
            self._gone.set()

    async def _pump(self) -> None:
        error: BaseException | None = None
        delivered = True
        try:
            # `aclosing` rather than a bare `async for`: breaking out of the
            # loop leaves the upstream generator suspended, and its `finally` is
            # what stamps the upstream duration the overhead metric is computed
            # against.
            async with aclosing(self._source) as source:
                async for chunk in source:
                    if delivered and not await self._offer(chunk):
                        delivered = False
                        if not self._complete:
                            break
        except Exception as exc:  # noqa: BLE001 - the stream's record is written whatever ended it
            error = exc
        finally:
            if delivered:
                await self._offer(_End(error))
            await self._finish()

    async def _offer(self, item: bytes | _End) -> bool:
        """Hand one item to the reader. False once the reader is gone."""
        if self._gone.is_set():
            return False
        try:
            self._queue.put_nowait(item)
            return True
        except asyncio.QueueFull:
            pass

        # Full: the reader is behind, or it stopped existing. Only waiting tells
        # the two apart.
        try:
            await asyncio.wait_for(self._queue.put(item), timeout=_ABANDON_S)
            return True
        except TimeoutError:
            logger.info("client stopped reading; recording what was captured")
            return False


# How long shutdown waits for relays that are still reading. Long enough for a
# stream to finish a sentence, short enough that a hung upstream cannot hold a
# container open past its termination grace period.
_DRAIN_S = 5.0


async def drain() -> None:
    """Let in-flight relays finish recording. Called at shutdown."""
    if not _running:
        return
    await asyncio.wait(set(_running), timeout=_DRAIN_S)
