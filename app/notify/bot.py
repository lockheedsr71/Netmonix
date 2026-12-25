"""ربات تلگرام: اعلان‌های رویداد، دستورات دوطرفه و گزارش روزانه."""
from __future__ import annotations

import asyncio
import datetime as dt
import time

from sqlalchemy import func, select

from ..database import SessionLocal
from ..models import Event, Target
from ..services.stats import target_uptime
from .telegram import TelegramClient, invalidate_cache, is_on, load_settings_dict, queue
from .webhook import queue as wh_queue


def _fmt(name: str, address: str, state: str, lat=None) -> str:
    icon = {"up": "✅", "down": "🔴", "unknown": "⚪️"}.get(state, "⚪️")
    lat_s = f" — {lat:.0f}ms" if lat else ""
    return f"{icon} <b>{name}</b> (<code>{address}</code>){lat_s}"


def _fa_time(ts=None) -> str:
    return dt.datetime.fromtimestamp(ts or time.time()).strftime("%H:%M:%S")


def _fa_date(ts=None) -> str:
    return dt.datetime.fromtimestamp(ts or time.time()).strftime("%Y-%m-%d")


# ---------- توابع اعلان (با بررسی کلیدهای تنظیمات) ----------

async def notify_down(name: str, address: str, reason: str = "") -> None:
    if not is_on("tg_notify_down"):
        return
    text = (
        f"🔴 <b>قطع اتصال</b>\n"
        f"تارگت: <b>{name}</b>\n"
        f"آدرس: <code>{address}</code>\n"
        f"زمان: {_fa_time()}"
    )
    if reason:
        text += f"\n🧭 علت احتمالی: {reason}"
    queue.put(text)
    wh_queue.put_event("🔴 قطع اتصال", text, kind="down", target=address)


async def notify_up(name: str, address: str, duration_sec: int | None) -> None:
    if not is_on("tg_notify_up"):
        return
    dur = ""
    if duration_sec is not None:
        m, s = divmod(duration_sec, 60)
        h, m = divmod(m, 60)
        parts = []
        if h:
            parts.append(f"{h} ساعت")
        if m:
            parts.append(f"{m} دقیقه")
        if s or not parts:
            parts.append(f"{s} ثانیه")
        dur = f"مدت قطعی: {' و '.join(parts)}"
    queue.put(
        f"🟢 <b>بازگشت اتصال</b>\n"
        f"تارگت: <b>{name}</b>\n"
        f"آدرس: <code>{address}</code>\n"
        f"{dur}\n"
        f"زمان: {_fa_time()}"
    )
    wh_queue.put_event("🟢 بازگشت اتصال",
                       f"🟢 <b>بازگشت اتصال</b><br>تارگت: <b>{name}</b> (<code>{address}</code>)<br>{dur}",
                       kind="up", target=address)


async def notify_port(name: str, address: str, port: int, opened: bool, service: str | None) -> None:
    if not is_on("tg_notify_port"):
        return
    icon = "🔓" if opened else "🔒"
    verb = "باز شد" if opened else "بسته شد"
    text = (
        f"{icon} <b>پورت {port} {verb}</b>\n"
        f"تارگت: <b>{name}</b> (<code>{address}</code>)\n"
        f"سرویس: {service or '؟'}\n"
        f"زمان: {_fa_time()}"
    )
    queue.put(text)
    wh_queue.put_event(f"{icon} پورت {port} {verb}", text, kind="port", target=address)


async def notify_dns(name: str, address: str, old_ip: str, new_ip: str) -> None:
    if not is_on("tg_notify_dns"):
        return
    text = (
        f"🌐 <b>تغییر IP دامنه</b>\n"
        f"دامنه: <b>{name}</b> (<code>{address}</code>)\n"
        f"IP قبلی: <code>{old_ip}</code>\n"
        f"IP جدید: <code>{new_ip}</code>\n"
        f"زمان: {_fa_time()}"
    )
    queue.put(text)
    wh_queue.put_event("🌐 تغییر IP دامنه", text, kind="dns", target=address)


async def notify_new_device(ip: str, mac: str | None, vendor: str | None, hostname: str | None) -> None:
    if not is_on("tg_notify_newdev"):
        return
    lines = [f"🆕 <b>دستگاه جدید در شبکه</b>", f"IP: <code>{ip}</code>"]
    if hostname:
        lines.append(f"نام میزبان: {hostname}")
    if mac:
        lines.append(f"MAC: <code>{mac}</code>")
    if vendor:
        lines.append(f"سازنده: {vendor}")
    lines.append(f"زمان: {_fa_time()}")
    text = "\n".join(lines)
    queue.put(text)
    wh_queue.put_event("🆕 دستگاه جدید در شبکه", text, kind="newdev", target=ip)


async def notify_quality(kind: str, name: str, address: str, q: dict) -> None:
    """افت کیفیت / بازگشت کیفیت — جدا از قطع کامل."""
    if not is_on("tg_notify_quality"):
        return
    if kind == "degraded":
        text = (
            f"📉 <b>افت کیفیت</b>\n"
            f"تارگت: <b>{name}</b> (<code>{address}</code>)\n"
            f"Loss: {q.get('loss_pct')}٪ | p95: {q.get('p95_ms')}ms | Jitter: {q.get('jitter_ms')}ms\n"
            f"زمان: {_fa_time()}"
        )
        title = "📉 افت کیفیت"
    else:
        text = (
            f"📈 <b>بازگشت کیفیت</b>\n"
            f"تارگت: <b>{name}</b> (<code>{address}</code>)\n"
            f"Loss: {q.get('loss_pct')}٪ | p95: {q.get('p95_ms')}ms\n"
            f"زمان: {_fa_time()}"
        )
        title = "📈 بازگشت کیفیت"
    queue.put(text)
    wh_queue.put_event(title, text, kind=kind, target=address)


async def notify_ssl(kind: str, name: str, host: str, days: float | None, detail: str) -> None:
    """هشدار انقضای گواهی SSL / اطلاع تمدید."""
    if not is_on("tg_notify_ssl"):
        return
    if kind == "ssl_renewed":
        title = "🔐 گواهی SSL تمدید شد"
        text = (
            f"🔐 <b>گواهی SSL تمدید شد</b>\n"
            f"دامنه: <b>{host}</b>\n"
            f"اعتبار جدید: {round(days)} روز\n"
            f"زمان: {_fa_time()}"
        )
    else:
        title = "⚠️ انقضای گواهی SSL"
        exp = f"{round(days)} روز دیگر" if days and days > 0 else "منقضی شده!"
        text = (
            f"⚠️ <b>هشدار انقضای گواهی SSL</b>\n"
            f"دامنه: <b>{host}</b>\n"
            f"وضعیت: {exp}\n"
            f"زمان: {_fa_time()}"
        )
    queue.put(text)
    wh_queue.put_event(title, text, kind=kind, target=host)


async def notify_lte(kind: str, detail: str) -> None:
    """اعلان وضعیت مودم LTE: قطع دسترسی / بازگشت / افت سیگنال / بازگشت سیگنال."""
    if not is_on("tg_notify_lte"):
        return
    meta = {
        "lte_down":    ("📡 قطع دسترسی مودم LTE", "🔴"),
        "lte_up":      ("📡 بازگشت دسترسی مودم LTE", "🟢"),
        "lte_degraded": ("📉 افت سیگنال LTE", "⚠️"),
        "lte_ok":      ("📈 بازگشت سیگنال LTE", "✅"),
    }
    title, _icon = meta.get(kind, ("📡 LTE", "📡"))
    text = f"{title}\n{detail}\nزمان: {_fa_time()}"
    queue.put(text)
    wh_queue.put_event(title, text, kind=kind, target="lte-modem")


def _lte_signal_line(s) -> str:
    """یک خط خلاصهٔ سیگنال از ردیف/آمار LteSample."""
    if not s or not s.get("ok"):
        return "🔴 مودم پاسخ نمی‌دهد"
    def v(k, u=""):
        x = s.get(k)
        return f"{x}{u}" if x is not None else "—"
    return f"RSRP: {v('rsrp')}dBm | RSRQ: {v('rsrq')}dB | SINR: {v('sinr')}dB | RSSI: {v('rssi')}dBm"


async def _cmd_lte() -> str:
    """دستور /lte — وضعیت لحظه‌ای مودم + آمار ۲۴ ساعت."""
    from ..monitor.ltemon import LAST
    from ..services.lte_stats import lte_stats

    cfg = await load_settings_dict()
    if cfg.get("lte_enabled") != "1":
        return "مانیتورینگ LTE غیرفعال است (تنظیمات)."
    lines = ["📡 <b>وضعیت مودم LTE</b>", ""]
    if not LAST:
        lines.append("هنوز نمونه‌ای برداشت نشده — چند ثانیه بعد دوباره امتحان کنید.")
        return "\n".join(lines)
    s = LAST
    if s.get("ok"):
        lines.append("🟢 مودم آنلاین است")
        lines.append(f"<code>{_lte_signal_line(s)}</code>")
        meta_bits = []
        if s.get("band") is not None:
            meta_bits.append(f"باند {s['band']}")
        if s.get("earfcn") is not None:
            meta_bits.append(f"EARFCN {s['earfcn']}")
        if s.get("pci") is not None:
            meta_bits.append(f"PCI {s['pci']}")
        if s.get("rrc_state"):
            meta_bits.append(s["rrc_state"])
        if meta_bits:
            lines.append(" | ".join(meta_bits))
        conn = s.get("connect_status")
        if conn and conn.lower() != "connect":
            lines.append("⚠️ اتصال اینترنت مودم قطع است")
        if s.get("wan_ip"):
            lines.append(f"WAN IP: <code>{s['wan_ip']}</code>")
    else:
        lines.append(f"🔴 مودم در دسترس نیست — {s.get('error') or 'نامشخص'}")
    ts = s.get("ts")
    if ts:
        lines.append(f"آخرین نمونه: {_fa_time(ts)}")
    # آمار ۲۴ ساعت
    try:
        st = await lte_stats(1440)
        if st["samples"]:
            f = st["fields"]
            lines += ["", f"📊 <b>۲۴ ساعت</b> — {st['samples']} نمونه، دسترسی {st['availability_pct']}٪"]
            avg = lambda d: "—" if d["avg"] is None else f"{d['avg']}"
            lines.append(f"RSRP میانگین: {avg(f['rsrp'])}dBm | SINR میانگین: {avg(f['sinr'])}dB")
    except Exception:
        pass
    return "\n".join(lines)


# ---------- دستورات دوطرفه ----------

async def _cmd_status() -> str:
    async with SessionLocal() as s:
        res = await s.execute(select(Target).order_by(Target.created_at))
        targets = res.scalars().all()
    if not targets:
        return "تارگتی تعریف نشده است."
    up = sum(1 for t in targets if t.state == "up")
    down = sum(1 for t in targets if t.state == "down")
    lines = [f"📊 <b>وضعیت تارگت‌ها</b> — ✅ {up} | 🔴 {down}", ""]
    lines += [_fmt(t.name or t.address, t.address, t.state, t.last_latency) for t in targets]
    return "\n".join(lines)


async def _cmd_down() -> str:
    async with SessionLocal() as s:
        res = await s.execute(select(Target).where(Target.state == "down"))
        targets = res.scalars().all()
    if not targets:
        return "✅ همه تارگت‌ها متصل هستند."
    lines = ["🔴 <b>قطع‌های فعال:</b>", ""]
    lines += [_fmt(t.name or t.address, t.address, "down") for t in targets]
    return "\n".join(lines)


async def _cmd_uptime() -> str:
    async with SessionLocal() as s:
        res = await s.execute(select(Target).order_by(Target.created_at))
        targets = res.scalars().all()
    if not targets:
        return "تارگتی تعریف نشده است."
    lines = ["📈 <b>آپ‌تایم ۲۴ ساعت اخیر</b>", ""]
    for t in targets:
        u = await target_uptime(t.id, 86400)
        u_s = f"{u:.1f}٪" if u is not None else "—"
        icon = "✅" if t.state == "up" else "🔴" if t.state == "down" else "⚪️"
        lines.append(f"{icon} <b>{t.name or t.address}</b>: {u_s}")
    return "\n".join(lines)


COMMANDS = {
    "/status": _cmd_status,
    "/down": _cmd_down,
    "/uptime": _cmd_uptime,
    "/lte": _cmd_lte,
}
HELP = (
    "دستورات NetMoniX:\n"
    "/status — وضعیت همه تارگت‌ها\n"
    "/down — فقط قطع‌های فعال\n"
    "/uptime — آپ‌تایم ۲۴ ساعت\n"
    "/lte — وضعیت سیگنال مودم LTE\n"
)


class TelegramBot:
    """Long-polling worker برای دستورات + گزارش روزانه."""

    def __init__(self) -> None:
        self._task: asyncio.Task | None = None
        self._report_task: asyncio.Task | None = None
        self._offset: int | None = None

    def restart(self) -> None:
        self.stop()
        self._task = asyncio.create_task(self._poll_loop())
        self._report_task = asyncio.create_task(self._report_loop())
        print("[telegram] ربات فعال شد")

    def stop(self) -> None:
        for t in (self._task, self._report_task):
            if t:
                t.cancel()
        self._task = self._report_task = None

    # ---- دستورات ----
    async def _poll_loop(self) -> None:
        try:
            while True:
                cfg = await load_settings_dict()
                token = cfg.get("tg_bot_token", "")
                chat_id = str(cfg.get("tg_chat_id", ""))
                if not cfg.get("tg_enabled") == "1" or not token or not chat_id:
                    await asyncio.sleep(10)
                    continue
                client = TelegramClient(token, cfg.get("tg_proxy") or None)
                try:
                    updates = await client.get_updates(offset=self._offset, timeout=25)
                    for upd in updates:
                        self._offset = upd["update_id"] + 1
                        msg = upd.get("message") or {}
                        chat = str((msg.get("chat") or {}).get("id", ""))
                        text = (msg.get("text") or "").strip()
                        if chat != chat_id:
                            continue  # فقط چت مجاز
                        await self._handle(client, chat_id, text)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    print(f"[telegram] polling: {exc!r}")
                    await asyncio.sleep(15)
        except asyncio.CancelledError:
            pass

    async def _handle(self, client: TelegramClient, chat_id: str, text: str) -> None:
        if not text:
            return
        cmd = text.split()[0].split("@")[0].lower()
        handler = COMMANDS.get(cmd)
        if handler:
            try:
                reply = await handler()
            except Exception as exc:
                # خطای داخل دستور → پیام خطا به کاربر، نه سکوت
                print(f"[telegram] خطای {cmd}: {exc!r}")
                reply = f"⚠️ خطا در اجرای {cmd}: {type(exc).__name__}"
        elif cmd == "/start" or cmd == "/help":
            reply = HELP
        elif cmd == "/chatid":
            reply = f"Chat ID این چت: <code>{chat_id}</code>"
        else:
            return
        try:
            await client.send_message(chat_id, reply)
        except Exception as exc:
            print(f"[telegram] پاسخ دستور: {exc!r}")

    # ---- گزارش روزانه ----
    async def _report_loop(self) -> None:
        sent_date = None
        try:
            while True:
                await asyncio.sleep(60)
                cfg = await load_settings_dict()
                if cfg.get("tg_enabled") != "1" or cfg.get("tg_daily_report") != "1":
                    continue
                if not cfg.get("tg_bot_token") or not cfg.get("tg_chat_id"):
                    continue
                now = dt.datetime.now()
                if now.hour != int(cfg.get("tg_report_hour", 8)) or now.minute >= 2:
                    continue
                if sent_date == now.date():
                    continue
                sent_date = now.date()
                try:
                    await self._send_daily_report()
                except Exception as exc:
                    print(f"[telegram] گزارش روزانه: {exc!r}")
        except asyncio.CancelledError:
            pass

    async def send_daily_report(self) -> str:
        """ساخت و ارسال گزارش — برای تست هم استفاده می‌شود."""
        cfg = await load_settings_dict()
        if not cfg.get("tg_bot_token") or not cfg.get("tg_chat_id"):
            raise RuntimeError("ابتدا Bot Token و Chat ID را ذخیره کنید")
        text = await self._build_daily_report()
        client = TelegramClient(cfg["tg_bot_token"], cfg.get("tg_proxy") or None)
        await client.send_message(str(cfg["tg_chat_id"]), text)
        return text

    async def _build_daily_report(self) -> str:
        since = int(time.time()) - 86400
        async with SessionLocal() as s:
            res = await s.execute(select(Target).order_by(Target.created_at))
            targets = res.scalars().all()
            res = await s.execute(
                select(func.count(Event.id), func.sum(Event.duration_sec))
                .where(Event.kind == "down", Event.ts >= since)
            )
            down_count, down_sum = res.one()

        up = sum(1 for t in targets if t.state == "up")
        down = sum(1 for t in targets if t.state == "down")
        paused = sum(1 for t in targets if not t.enabled)
        lines = [
            f"📋 <b>گزارش روزانه NetMoniX</b> — {_fa_date()}",
            f"✅ متصل: {up}  |  🔴 قطع: {down}  |  ⏸ مکث: {paused}",
            "",
        ]
        for t in targets:
            u = await target_uptime(t.id, 86400)
            u_s = f"{u:.1f}٪" if u is not None else "—"
            icon = "✅" if t.state == "up" else "🔴" if t.state == "down" else "⚪️"
            lines.append(f"{icon} <b>{t.name or t.address}</b> — {u_s}")
        if down_count:
            m = (down_sum or 0) // 60
            lines.append("")
            lines.append(f"🔻 قطعی‌های ۲۴ ساعت اخیر: {down_count} مورد (مجموع ~{m} دقیقه)")

        # بخش LTE — فقط وقتی مانیتورینگ فعال است
        cfg = await load_settings_dict()
        if cfg.get("lte_enabled") == "1":
            try:
                from ..services.lte_stats import lte_stats as _lte_stats

                st = await _lte_stats(1440)
                if st["samples"]:
                    lines += ["", "📡 <b>مودم LTE (۲۴ ساعت)</b>"]
                    lines.append(f"دسترسی مودم: {st['availability_pct']}٪")
                    f = st["fields"]
                    avg = lambda d: "—" if d["avg"] is None else f"{d['avg']}"
                    lines.append(
                        f"RSRP {avg(f['rsrp'])}dBm | SINR {avg(f['sinr'])}dB | RSRQ {avg(f['rsrq'])}dB"
                    )
                    meta = st.get("meta") or {}
                    if meta.get("wan_ip"):
                        lines.append(f"WAN IP: <code>{meta['wan_ip']}</code>")
            except Exception as exc:
                print(f"[telegram] بخش LTE گزارش: {exc!r}")
        return "\n".join(lines)

    async def send_test(self) -> None:
        cfg = await load_settings_dict()
        if not cfg.get("tg_bot_token") or not cfg.get("tg_chat_id"):
            raise RuntimeError("ابتدا Bot Token و Chat ID را ذخیره کنید")
        client = TelegramClient(cfg["tg_bot_token"], cfg.get("tg_proxy") or None)
        await client.send_message(str(cfg["tg_chat_id"]),
                                  "🔧 <b>پیام آزمایشی NetMoniX</b>\nاتصال با موفقیت برقرار شد. "
                                  f"زمان: {_fa_time()}")


bot = TelegramBot()


async def startup() -> None:
    """فراخوانی هنگام بالا آمدن برنامه."""
    await load_settings_dict(force=True)
    queue.start()
    from .webhook import queue as wh_queue

    wh_queue.start()
    cfg = await load_settings_dict()
    if cfg.get("tg_enabled") == "1" and cfg.get("tg_bot_token") and cfg.get("tg_chat_id"):
        bot.restart()


async def reload_and_restart() -> None:
    """فراخوانی بعد از ذخیره تنظیمات."""
    invalidate_cache()
    await load_settings_dict(force=True)
    cfg = await load_settings_dict()
    if cfg.get("tg_enabled") == "1" and cfg.get("tg_bot_token") and cfg.get("tg_chat_id"):
        bot.restart()
    else:
        bot.stop()
