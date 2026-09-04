import asyncio
import logging
from typing import Dict, List

from fastapi import WebSocket

logger = logging.getLogger(__name__)

SEND_TIMEOUT = 5.0  # seconds to wait for a single client send before dropping it
QUEUE_MAXSIZE = 100  # per-client outbound backlog before we drop the client


class ConnectionManager:
    def __init__(self):
        self.active: List[WebSocket] = []
        self._queues: Dict[WebSocket, "asyncio.Queue[dict]"] = {}
        self._writers: Dict[WebSocket, "asyncio.Task"] = {}

    async def connect(self, ws: WebSocket):
        await ws.accept()
        queue: "asyncio.Queue[dict]" = asyncio.Queue(maxsize=QUEUE_MAXSIZE)
        self.active.append(ws)
        self._queues[ws] = queue
        self._writers[ws] = asyncio.create_task(self._writer(ws, queue))

    def disconnect(self, ws: WebSocket):
        if ws in self.active:
            self.active.remove(ws)
        self._queues.pop(ws, None)
        writer = self._writers.pop(ws, None)
        # A writer may call disconnect() on itself after a failed send; don't
        # cancel the task that's currently running this code.
        if writer and writer is not asyncio.current_task():
            writer.cancel()

    async def _writer(self, ws: WebSocket, queue: "asyncio.Queue[dict]"):
        # One task per connection drains its own queue in order, so a slow
        # or stalled client only ever delays itself, never other clients or
        # the request that called broadcast().
        try:
            while True:
                message = await queue.get()
                try:
                    await asyncio.wait_for(ws.send_json(message), timeout=SEND_TIMEOUT)
                except Exception:
                    logger.info("Dropping WebSocket client after failed/slow send")
                    self.disconnect(ws)
                    return
        except asyncio.CancelledError:
            pass

    async def broadcast(self, message: dict):
        # Enqueue to each client's own queue rather than sending here: this
        # keeps broadcast() non-blocking for HTTP callers and lets each
        # writer pace itself independently. The loop below has no await, so
        # it can't interleave with a concurrent broadcast() call, which
        # keeps per-client delivery order matching call order.
        for ws in list(self.active):
            queue = self._queues.get(ws)
            if queue is None:
                continue
            try:
                queue.put_nowait(message)
            except asyncio.QueueFull:
                logger.info("Dropping WebSocket client: outbound queue full")
                self.disconnect(ws)


manager = ConnectionManager()
