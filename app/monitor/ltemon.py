"""مانیتور سیگنال مودم LTE: نمونه‌برداری دوره‌ای از پنل مودم + ذخیره سری زمانی.

پنل مودم یک endpoint JSON دارد (POST /cgi-bin/http.cgi) که با شمارهٔ فرمان جواب می‌دهد:
  cmd 82  → وضعیت LTE (RSRP/RSRQ/SINR/RSSI/TX Power/سلول/باند) — پیام «کلید@مقدار$کلید@مقدار»
  cmd 113 → وضعیت سیستم (وضعیت اتصال داده، WAN IP و...)
هر نمونه در جدول lte_samples ذخیره و با WebSocket (type=lte_sample) پخش می‌شود.
"""
from __future__ import annotations

import asyncio
import time

from sqlalchemy import delete

from ..config import settings
from ..database import SessionLocal
from ..models import LteSample
from ..notify.telegram import load_settings_dict

# فرمان‌های پنل مودم (RequestCmd در main.js خود مودم)
CMD_LTE_STATUS = 82
CMD_SYS_STATUS = 113

# نگاشت «کلید پاسخ مودم» → «ستون LteSample»
LTE_FIELDS = {
    "EARFCN/ARFCN": "earfcn",
    "Frequency Band": "band",
    "Downlink Bandwidth": "dl_bw",
    "RSRP": "rsrp",
    "RSRP2": "rsrp2",
    "RSRQ": "rsrq",
    "SINR": "sinr",
    "SINR2": "sinr2",
    "TZTXPOWER": "tx_power",
    "Serving CellID": "cell_id",
    "Physical CellID": "pci",
    "RSSI": "rssi",
    "CINR": "cinr",
    "RRCState": "rrc_state",
    "UL_MCS": "ul_mcs",
    "DL_MCS": "dl_mcs",
}
SYS_FIELDS = {
    "connectStatus": "connect_status",
    "wanIp": "wan_ip",
}

# ستون‌هایی که عدد هستند (بقیه رشته می‌مانند)
NUMERIC_COLS = frozenset((
    "earfcn", "rsrp", "rsrp2", "rsrq", "sinr", "sinr2", "tx_power",
    "cell_id", "pci", "rssi", "cinr",
))
# مقادیری که مودم به‌جای عدد می‌فرستد (نامعتبر → None)
_JUNK = {"", "NULL", "N/A", "NA", "--", "-"}

# آخرین نمونه در حافظه (برای نمایش فوری در API بدون کوئری)
LAST: dict = {}

HIDDEN_COLS = ("id",)


def _to_num(value: str):
    """تبدیل مطمئن رشته به عدد int/float؛ نامعتبر → None."""
    v = value.strip()
    if v.upper() in _JUNK:
        return None
    try:
        return int(v)
    except ValueError:
        try:
            return float(v)
        except ValueError:
            return None


def parse_lte_message(message: str) -> dict:
    """پیام «کلید@مقدار$کلید@مقدار» مودم را به dict ستون‌های LteSample تبدیل می‌کند."""
    cols: dict = {}
    for part in str(message or "").split("$"):
        key, sep, value = part.partition("@")
        if not sep:
            continue
        col = LTE_FIELDS.get(key.strip())
        if not col:
            continue
        value = value.strip()
        if col in NUMERIC_COLS:
            cols[col] = _to_num(value)
        else:
            cols[col] = None if value.upper() in _JUNK else value
    return cols


async def _post(base: str, cmd: int, timeout: float = 8.0) -> dict:
    """یک فرمان JSON به پنل مودم می‌فرستد و پاسخ را برمی‌گرداند (خطا → Exception).

    trust_env=False: مودم هدف مستقیم در LAN است — پروکسی محیطی (http_proxy) نباید
    در میانه باشد؛ وگرنه درخواست کند می‌شود و با نبود پروکسی کل مانیتورینگ می‌میرد.
    """
    import httpx

    url = base.rstrip("/") + "/cgi-bin/http.cgi"
    body = {"cmd": cmd, "method": "POST", "sessionId": "", "language": "EN"}
    headers = {
        "Referer": base.rstrip("/") + "/login.html",
        "Content-Type": "application/json; charset=UTF-8",
    }
    async with httpx.AsyncClient(timeout=timeout, trust_env=False) as client:
        res = await client.post(url, json=body, headers=headers)
        res.raise_for_status()
        data = res.json()
    if not data.get("success"):
        raise RuntimeError(data.get("message") or f"فرمان {cmd} ناموفق بود")
    return data


async def fetch_sample(base: str) -> dict:
    """خواندن یک نمونه از مودم — خروجی: ستون‌های LteSample (بدون ts/ok).

    وضعیت سیستم اختیاری است: اگر آن فرمان fail شود فقط connect_status/wan_ip خالی می‌مانند.
    """
    lte = await _post(base, CMD_LTE_STATUS)
    cols = parse_lte_message(lte.get("message"))
    if not any(cols.get(c) is not None for c in ("rsrp", "sinr", "rssi")):
        # هیچ فیلد سیگنالی در پاسخ نبود — نمونهٔ معتبر نیست
        raise RuntimeError("پاسخ مودم فاقد فیلد سیگنال است")
    try:
        sysinfo = await _post(base, CMD_SYS_STATUS)
    except Exception:
        sysinfo = {}
    for key, col in SYS_FIELDS.items():
        value = str(sysinfo.get(key) or "").strip()
        cols[col] = None if value.upper() in _JUNK else value
    return cols


def sample_to_dict(row, fields: list[str] | None = None) -> dict:
    """ردیف LteSample → dict برای JSON (همیشه ts/ok؛ بقیهٔ ستون‌ها یا فقط fields)."""
    out = {"ts": row.ts, "ok": row.ok}
    if row.error:
        out["error"] = row.error
    names = fields or [c.name for c in LteSample.__table__.columns if c.name not in HIDDEN_COLS]
    out.update({f: getattr(row, f, None) for f in names})
    return out


async def sample_once() -> dict:
    """یک نمونه‌برداری کامل: خواندن از مودم → ذخیره در DB → هشدار → خروجی dict نمونه."""
    cfg = await load_settings_dict()
    base = str(cfg.get("lte_modem_url") or "").strip()
    cols: dict = {}
    error = None
    if not base:
        error = "آدرس مودم تنظیم نشده است"
    else:
        try:
            cols = await fetch_sample(base)
        except Exception as exc:
            error = str(exc)[:200] or exc.__class__.__name__

    row = LteSample(ts=int(time.time()), ok=error is None, error=error, **cols)
    async with SessionLocal() as s:
        s.add(row)
        await s.commit()

    global LAST
    LAST = sample_to_dict(row)
    await _check_alerts(cfg, LAST)
    return LAST


# ---------- هشدارها (قطعی دسترسی + افت سیگنال) با dedup ----------

# state در-حافظه: {down_notified, degraded_notified, bad_streak, weak_streak}
ALERT_STATE: dict = {
    "down": False,       # اعلان قطع دسترسی فعال است؟
    "degraded": False,   # اعلان افت سیگنال فعال است؟
    "bad_streak": 0,     # نمونه‌های متوالی ناموفق
    "weak_streak": 0,    # نمونه‌های متوالی زیر آستانه
}
FAIL_TRIGGER = 3   # خطاهای متوالی برای اعلان قطع مودم
WEAK_TRIGGER = 4   # نمونه‌های متوالی زیر آستانه برای اعلان افت سیگنال


async def _check_alerts(cfg: dict, sample: dict) -> None:
    """تشخیص قطع/بازگشت دسترسی مودم و افت/بازگشت سیگنال — هر حالت فقط یک‌بار اعلان می‌شود."""
    from ..notify.bot import notify_lte

    if sample.get("ok"):
        if ALERT_STATE["down"]:
            # بازگشت دسترسی پس از قطعی ثبت‌شده
            ALERT_STATE["down"] = False
            await notify_lte("lte_up",
                             f"مودم دوباره پاسخ داد.\n<code>{_sig_line(sample)}</code>")
        ALERT_STATE["bad_streak"] = 0
        await _check_signal(cfg, sample)
    else:
        ALERT_STATE["bad_streak"] += 1
        if ALERT_STATE["bad_streak"] == FAIL_TRIGGER:
            ALERT_STATE["down"] = True
            await notify_lte("lte_down", f"علت: {sample.get('error') or 'نامشخص'}")
        elif ALERT_STATE["bad_streak"] > FAIL_TRIGGER:
            pass  # اعلان قطع قبلاً داده شده
        # در قطع کامل، افت سیگنال reset می‌شود
        ALERT_STATE["weak_streak"] = 0
        if ALERT_STATE["degraded"]:
            ALERT_STATE["degraded"] = False


def _sig_line(s: dict) -> str:
    def v(k, u=""):
        x = s.get(k)
        return f"{x}{u}" if x is not None else "—"
    return f"RSRP {v('rsrp')}dBm | SINR {v('sinr')}dB | RSRQ {v('rsrq')}dB | RSSI {v('rssi')}dBm"


async def _check_signal(cfg: dict, sample: dict) -> None:
    """افت سیگنال: RSRP زیر حد یا SINR زیر حد در چند نمونهٔ متوالی — الگوی quality.py."""
    from ..notify.bot import notify_lte

    try:
        rsrp_min = int(cfg.get("lte_rsrp_min", -100))
        sinr_min = int(cfg.get("lte_sinr_min", 0))
    except (TypeError, ValueError):
        rsrp_min, sinr_min = -100, 0
    rsrp = sample.get("rsrp")
    sinr = sample.get("sinr")
    weak = (rsrp is not None and rsrp <= rsrp_min) or (sinr is not None and sinr <= sinr_min)

    if weak:
        ALERT_STATE["weak_streak"] += 1
        if ALERT_STATE["weak_streak"] == WEAK_TRIGGER:
            ALERT_STATE["degraded"] = True
            which = []
            if rsrp is not None and rsrp <= rsrp_min:
                which.append(f"RSRP {rsrp} ≤ {rsrp_min}dBm")
            if sinr is not None and sinr <= sinr_min:
                which.append(f"SINR {sinr} ≤ {sinr_min}dB")
            await notify_lte("lte_degraded",
                             "سیگنال ضعیف شد: " + " و ".join(which) +
                             f" ({WEAK_TRIGGER} نمونه متوالی)\n<code>{_sig_line(sample)}</code>")
    else:
        ALERT_STATE["weak_streak"] = 0
        if ALERT_STATE["degraded"]:
            ALERT_STATE["degraded"] = False
            await notify_lte("lte_ok",
                             f"سیگنال به حالت نرمال برگشت.\n<code>{_sig_line(sample)}</code>")


async def _trim(retention_days: int) -> None:
    """حذف نمونه‌های قدیمی‌تر از دورهٔ نگهداری."""
    cutoff = int(time.time()) - retention_days * 86400
    async with SessionLocal() as s:
        await s.execute(delete(LteSample).where(LteSample.ts < cutoff))
        await s.commit()


async def _loop() -> None:
    """نمونه‌برداری هر lte_interval_sec ثانیه؛ پاکسازی هر ۶ ساعت.

    دوره از ابتدای چرخه محاسبه می‌شود — زمان خود نمونه‌برداری (مودم کند جواب می‌دهد)
    از فاصله کم می‌شود تا فاصلهٔ واقعی نمونه‌ها همان تنظیم بماند.
    """
    from ..api.ws import hub

    last_trim = time.time()
    while True:
        cycle_start = time.monotonic()
        interval = 15
        try:
            cfg = await load_settings_dict()
            interval = max(5, min(int(cfg.get("lte_interval_sec") or 15), 3600))
            if str(cfg.get("lte_enabled")) == "1":
                sample = await sample_once()
                await hub.broadcast({"type": "lte_sample", "sample": sample})
            if time.time() - last_trim >= 6 * 3600:
                await _trim(settings.metric_retention_days)
                last_trim = time.time()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            print(f"[lte] خطا: {exc!r}")
            await asyncio.sleep(10)
            continue
        elapsed = time.monotonic() - cycle_start
        await asyncio.sleep(max(1, interval - elapsed))


_task: asyncio.Task | None = None


def start() -> None:
    global _task
    if _task is None or _task.done():
        _task = asyncio.create_task(_loop())
        print("[lte] مانیتورینگ سیگنال LTE فعال شد")


def stop() -> None:
    global _task
    if _task:
        _task.cancel()
        _task = None
