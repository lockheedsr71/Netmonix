"""هاب WebSocket — پخش زنده رویدادها به همه کلاینت‌های متصل."""
from __future__ import annotations

import asyncio
import json

from fastapi import WebSocket


class Hub:
    def __init__(self) -> None:
        self._clients: set[WebSocket] = set()
        self._lock = asyncio.Lock()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        async with self._lock:
            self._clients.add(ws)

    async def disconnect(self, ws: WebSocket) -> None:
        async with self._lock:
            self._clients.discard(ws)

    async def broadcast(self, payload: dict) -> None:
        """پخش به همه؛ کلاینت‌های مرده حذف می‌شوند."""
        if not self._clients:
            return
        message = json.dumps(payload, ensure_ascii=False)

        async def _send(ws: WebSocket) -> WebSocket | None:
            try:
                await asyncio.wait_for(ws.send_text(message), timeout=5)
                return None
            except Exception:
                return ws

        # پخش همزمان با timeout — کلاینت کند بقیه را قفل نمی‌کند؛ مرده‌ها حذف می‌شوند
        results = await asyncio.gather(*(_send(ws) for ws in list(self._clients)))
        dead = {ws for ws in results if ws is not None}
        if dead:
            async with self._lock:
                self._clients -= dead

    @property
    def count(self) -> int:
        return len(self._clients)


hub = Hub()
