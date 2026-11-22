"""وب‌هوک عمومی: ارسال رویدادها به URL دلخواه — قالب‌های Generic JSON / Slack / Discord.

صف مستقل با worker خودش — مانند صف تلگرام، مانیتورینگ هرگز بلاک نمی‌شود.
"""
from __future__ import annotations

import asyncio
import re
import time

from .telegram import load_settings_dict

_TAG_RE = re.compile(r"<[^>]+>")

FORMATS = ("generic", "slack", "discord")


def strip_html(text: str) -> str:
    """تلگرام HTML می‌فرستد؛ برای Slack/Discord/Generic تگ‌ها حذف می‌شوند."""
    return _TAG_RE.sub("", text).replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")


class WebhookQueue:
    """صف رویدادها با worker مستقل + retry."""

    def __init__(self) -> None:
        self.queue: asyncio.Queue = asyncio.Queue(maxsize=100)
        self._worker: asyncio.Task | None = None

    def start(self) -> None:
        if self._worker is None or self._worker.done():
            self._worker = asyncio.create_task(self._run())

    def stop(self) -> None:
        if self._worker:
            self._worker.cancel()
            self._worker = None

    def put_event(self, title: str, text: str, kind: str = "", target: str = "") -> None:
        """افزودن رویداد به صف — حتی اگر worker هنوز start نشده باشد."""
        if self._worker is None:
            self.start()
        try:
            self.queue.put_nowait({
                "title": title,
                "text": text,
                "kind": kind,
                "target": target,
                "ts": time.time(),
            })
        except asyncio.QueueFull:
            pass  # صف پر است — پیام حذف می‌شود (اولویت با رویدادهای تازه)

    async def _run(self) -> None:
        while True:
            try:
                item = await self.queue.get()
                await self._deliver(item)
            except asyncio.CancelledError:
                return
            except Exception as exc:
                print(f"[webhook] خطای worker: {exc!r}")
                await asyncio.sleep(2)

    def _payload(self, fmt: str, title: str, text: str, kind: str, target: str, ts: float) -> dict:
        plain = f"{title}\n{strip_html(text)}".strip()
        if fmt == "slack":
            return {"text": plain}
        if fmt == "discord":
            return {"content": plain}
        # generic: کل JSON کامل برای مصرف هر سیستمی
        return {"text": plain, "title": title, "kind": kind, "target": target, "ts": int(ts)}

    async def _deliver(self, item: dict) -> None:
        import httpx

        cfg = await load_settings_dict()
        if cfg.get("wh_enabled") != "1":
            return  # وب‌هوک خاموش است — هیچ درخواستی ارسال نمی‌شود
        url = str(cfg.get("wh_url", "")).strip()
        if not url:
            return
        fmt = cfg.get("wh_format") if cfg.get("wh_format") in FORMATS else "generic"
        payload = self._payload(fmt, item["title"], item["text"], item["kind"], item["target"], item["ts"])
        for attempt, delay in enumerate((0, 5, 15)):
            if delay:
                await asyncio.sleep(delay)
            try:
                async with httpx.AsyncClient(timeout=15) as client:
                    res = await client.post(url, json=payload)
                if res.status_code < 300:
                    return
                print(f"[webhook] پاسخ {res.status_code} — تلاش {attempt + 1}")
            except Exception as exc:
                print(f"[webhook] تلاش {attempt + 1} ناموفق: {exc!r}")
        print("[webhook] ارسال بعد از ۳ تلاش رد شد — پیام حذف شد")


queue = WebhookQueue()
