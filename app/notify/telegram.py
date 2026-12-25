"""هسته تلگرام: کلاینت HTTP، صف ارسال با retry و کش تنظیمات."""
from __future__ import annotations

import asyncio
import time

from ..database import SessionLocal
from ..models import Setting

# کلیدهای عددی تنظیمات (بقیه رشته می‌مانند)
NUMERIC_KEYS = {
    "default_interval", "ping_timeout_ms", "fail_threshold", "ok_threshold",
    "metric_retention_days", "tg_report_hour",
    "q_loss_pct", "q_latency_ms", "q_window", "ssl_interval_hours", "lte_interval_sec",
    "lte_rsrp_min", "lte_sinr_min",
}

TOGGLE_KEYS = ("tg_notify_down", "tg_notify_up", "tg_notify_port",
               "tg_notify_dns", "tg_notify_newdev", "tg_daily_report",
               "tg_notify_quality", "q_enabled", "wh_enabled", "snmp_enabled",
               "ssl_enabled", "lte_enabled", "tg_notify_lte")

TOGGLE_DEFAULTS = {
    "tg_notify_down": "1", "tg_notify_up": "1", "tg_notify_port": "1",
    "tg_notify_dns": "1", "tg_notify_newdev": "0", "tg_daily_report": "0",
    "tg_report_hour": "8",
    "tg_notify_quality": "1",
    # پایش کیفیت: loss/تاخیر بالای آستانه در پنجره چک‌ها → هشدار افت کیفیت
    "q_enabled": "1", "q_loss_pct": 10, "q_latency_ms": 500, "q_window": 20,
    # وب‌هوک عمومی (Generic JSON / Slack / Discord)
    "wh_enabled": "0", "wh_url": "", "wh_format": "generic",
    # شناسایی دستگاه‌ها: SNMP v2c
    "snmp_enabled": "1", "snmp_community": "public",
    # مانیتورینگ گواهی SSL (تارگت‌های دامنه)
    "ssl_enabled": "1", "ssl_interval_hours": 6, "tg_notify_ssl": "1",
    # مانیتورینگ سیگنال مودم LTE (خواندن وضعیت از پنل مودم)
    "lte_enabled": "1", "lte_modem_url": "http://192.168.95.1", "lte_interval_sec": 15,
    # هشدارهای LTE: تلگرام + آستانه‌های سیگنال (RSRP منفی‌تر از حد = ضعیف؛ SINR کمتر از حد = ضعیف)
    "tg_notify_lte": "1", "lte_rsrp_min": -100, "lte_sinr_min": 0,
}

DEFAULTS = {
    "default_interval": 15,
    "ping_timeout_ms": 1200,
    "fail_threshold": 3,
    "ok_threshold": 2,
    "metric_retention_days": 60,
    "default_ports": "80,443,22,3389,445,33,8080,3306,5432,6379,8000,8443",
    **TOGGLE_DEFAULTS,
}

# کش در-حافظه تنظیمات (برای جلوگیری از خواندن DB در هر رویداد)
_cfg: dict = {}
_cfg_loaded_ts: float = 0.0
CFG_TTL = 60  # ثانیه


async def load_settings_dict(force: bool = False) -> dict:
    """تنظیمات کامل از DB (با کش کوتاه‌مدت)."""
    global _cfg, _cfg_loaded_ts
    if not force and _cfg and time.time() - _cfg_loaded_ts < CFG_TTL:
        return _cfg
    async with SessionLocal() as s:
        res = await s.execute(Setting.__table__.select())
        stored = {row.key: row.value for row in res}
    out = {}
    for k in set(DEFAULTS) | set(stored):
        v = stored.get(k, str(DEFAULTS.get(k, "")))
        out[k] = int(v) if k in NUMERIC_KEYS and str(v).isdigit() else v
    _cfg = out
    _cfg_loaded_ts = time.time()
    return out


def invalidate_cache() -> None:
    global _cfg_loaded_ts
    _cfg_loaded_ts = 0.0


def is_on(key: str) -> bool:
    return str(_cfg.get(key, "0")) == "1"


# ---------- کلاینت ارسال ----------

class TelegramClient:
    def __init__(self, token: str, proxy: str | None = None):
        self.token = token
        self.proxy = proxy or None
        self.base = f"https://api.telegram.org/bot{token}"

    def _client(self):
        import httpx

        kwargs = {"timeout": 30}
        if self.proxy:
            kwargs["proxy"] = self.proxy
        return httpx.AsyncClient(**kwargs)

    async def send_message(self, chat_id: str, text: str) -> dict:
        async with self._client() as client:
            res = await client.post(
                f"{self.base}/sendMessage",
                json={"chat_id": chat_id, "text": text, "parse_mode": "HTML",
                      "disable_web_page_preview": True},
            )
            data = res.json()
            if not data.get("ok"):
                raise RuntimeError(f"Telegram API: {data.get('description', res.status_code)}")
            return data

    async def get_updates(self, offset: int | None = None, timeout: int = 0) -> list[dict]:
        async with self._client() as client:
            res = await client.get(
                f"{self.base}/getUpdates",
                params={"timeout": timeout, "offset": offset or 0, "allowed_updates": '["message"]'},
            )
            data = res.json()
            if not data.get("ok"):
                raise RuntimeError(f"Telegram API: {data.get('description', res.status_code)}")
            return data.get("result", [])


# ---------- صف ارسال با retry ----------

class NotifyQueue:
    """صف پیام‌ها با worker مستقل — مانیتورینگ هرگز بلاک نمی‌شود."""

    def __init__(self) -> None:
        self.queue: asyncio.Queue = asyncio.Queue(maxsize=200)
        self._worker: asyncio.Task | None = None

    def start(self) -> None:
        if self._worker is None or self._worker.done():
            self._worker = asyncio.create_task(self._run())

    def stop(self) -> None:
        if self._worker:
            self._worker.cancel()
            self._worker = None

    def put(self, text: str) -> None:
        """افزودن به صف — حتی اگر worker هنوز start نشده باشد."""
        if self._worker is None:
            self.start()
        try:
            self.queue.put_nowait(text)
        except asyncio.QueueFull:
            pass  # صف پر است — پیام حذف می‌شود (اولویت با رویدادهای تازه)

    async def _run(self) -> None:
        while True:
            try:
                text = await self.queue.get()
                await self._deliver(text)
            except asyncio.CancelledError:
                return
            except Exception as exc:
                print(f"[telegram] خطای worker: {exc!r}")
                await asyncio.sleep(2)

    async def _deliver(self, text: str) -> None:
        cfg = await load_settings_dict()
        if cfg.get("tg_enabled") != "1":
            return  # ربات خاموش است — هیچ پیامی ارسال نمی‌شود
        token = cfg.get("tg_bot_token", "")
        chat_id = str(cfg.get("tg_chat_id", ""))
        if not token or not chat_id:
            return  # تنظیم نشده — بی‌صدا رد می‌شود
        client = TelegramClient(token, cfg.get("tg_proxy") or None)
        for attempt, delay in enumerate((0, 5, 15, 30)):
            if delay:
                await asyncio.sleep(delay)
            try:
                await client.send_message(chat_id, text)
                return
            except Exception as exc:
                print(f"[telegram] تلاش {attempt + 1} ناموفق: {exc!r}")
        print("[telegram] ارسال بعد از ۴ تلاش رد شد — پیام حذف شد")


queue = NotifyQueue()
