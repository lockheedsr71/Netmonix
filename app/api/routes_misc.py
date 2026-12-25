"""APIهای عمومی: رویدادها، تنظیمات، وضعیت، WebSocket."""
from __future__ import annotations

import csv
import io
import time

from fastapi import APIRouter, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse
from sqlalchemy import func, select

from ..config import settings
from ..database import SessionLocal
from ..models import Event, Maintenance, Setting, Target
from ..schemas import ChangePasswordRequest, EventNote, LoginRequest, MaintenanceCreate, SettingsUpdate
from ..services.stats import dashboard_stats, target_uptime
from .ws import hub

router = APIRouter(prefix="/api", tags=["misc"])

KIND_LABELS = {
    "up": "اتصال برقرار شد",
    "down": "اتصال قطع شد",
    "port_opened": "پورت باز شد",
    "port_closed": "پورت بسته شد",
    "dns_changed": "تغییر DNS",
    "degraded": "افت کیفیت",
    "quality_ok": "بازگشت کیفیت",
    "ssl_expiring": "انقضای گواهی SSL",
    "ssl_renewed": "تمدید گواهی SSL",
    "domain_expiring": "انقضای ثبت دامنه",
    "domain_renewed": "تمدید ثبت دامنه",
    "dns_mismatch": "ناهماهنگی DNS",
    "dns_ok": "DNS نرمال شد",
    "public_ip_changed": "تغییر IP عمومی سرور",
}


@router.get("/events")
async def list_events(kind: str | None = None, target_id: int | None = None, limit: int = 200):
    limit = min(limit, 1000)
    async with SessionLocal() as s:
        q = (
            select(Event, Target.address, Target.name)
            .join(Target, Event.target_id == Target.id, isouter=True)
            .order_by(Event.ts.desc())
            .limit(limit)
        )
        if kind:
            q = q.where(Event.kind == kind)
        if target_id:
            q = q.where(Event.target_id == target_id)
        res = await s.execute(q)
        rows = res.all()
        return {
            "events": [
                {
                    "id": e.id, "kind": e.kind, "kind_label": KIND_LABELS.get(e.kind, e.kind),
                    "ts": e.ts, "recovered_ts": e.recovered_ts, "duration_sec": e.duration_sec,
                    "detail": e.detail, "note": e.note, "target_id": e.target_id,
                    "target_address": addr, "target_name": name,
                }
                for e, addr, name in rows
            ]
        }


@router.post("/events/{event_id}/note")
async def set_event_note(event_id: int, body: EventNote):
    """ثبت/ویرایش یادداشت دستی روی یک رویداد (مثلاً علت قطعی)."""
    async with SessionLocal() as s:
        e = await s.get(Event, event_id)
        if not e:
            raise HTTPException(404, "رویداد یافت نشد")
        e.note = body.note.strip() or None
        await s.commit()
        return {"ok": True, "note": e.note}


@router.get("/events/export.csv")
async def export_events_csv():
    async with SessionLocal() as s:
        res = await s.execute(
            select(Event, Target.address, Target.name)
            .join(Target, Event.target_id == Target.id, isouter=True)
            .order_by(Event.ts.desc())
            .limit(10000)
        )
        rows = res.all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "kind", "datetime", "target", "detail", "duration_sec", "recovered", "note"])
    for e, addr, name in rows:
        dt = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e.ts))
        rec = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e.recovered_ts)) if e.recovered_ts else ""
        writer.writerow([e.id, e.kind, dt, addr or "-", e.detail or "", e.duration_sec or "", rec, e.note or ""])
    from fastapi.responses import StreamingResponse

    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=NetMoniX-events.csv"},
    )


@router.get("/stats")
async def stats():
    return await dashboard_stats()


@router.get("/status")
async def status():
    from .routes_ports import RUNNING_PORT_SCANS
    from .routes_scan import SCAN_STATE

    return {
        "ws_clients": hub.count,
        "uptime_ts": int(time.time()),
        "scan": {k: SCAN_STATE[k] for k in ("running", "cidr", "done", "total", "found")},
        "port_scans": list(RUNNING_PORT_SCANS.values()),
    }


# ---------- تنظیمات ----------

from ..notify.telegram import DEFAULTS, NUMERIC_KEYS  # noqa: E402

SETTING_KEYS = (
    "default_interval", "ping_timeout_ms", "fail_threshold", "ok_threshold",
    "metric_retention_days", "default_ports",
    # پایش کیفیت
    "q_enabled", "q_loss_pct", "q_latency_ms", "q_window",
    # تلگرام
    "tg_enabled", "tg_bot_token", "tg_chat_id", "tg_proxy",
    "tg_notify_down", "tg_notify_up", "tg_notify_port",
    "tg_notify_dns", "tg_notify_newdev", "tg_notify_quality", "tg_daily_report", "tg_report_hour",
    # وب‌هوک
    "wh_enabled", "wh_url", "wh_format",
    # شناسایی دستگاه‌ها
    "snmp_enabled", "snmp_community",
    # مانیتورینگ SSL
    "ssl_enabled", "ssl_interval_hours", "tg_notify_ssl",
    # مانیتورینگ سیگنال LTE
    "lte_enabled", "lte_modem_url", "lte_interval_sec",
    "tg_notify_lte", "lte_rsrp_min", "lte_sinr_min",
)


async def load_settings() -> dict:
    async with SessionLocal() as s:
        res = await s.execute(select(Setting))
        stored = {row.key: row.value for row in res.scalars()}
    out = {}
    for k in SETTING_KEYS:
        v = stored.get(k, str(DEFAULTS.get(k, "")))
        # isdigit برای اعداد منفی False است — آستانه‌های LTE (dBm/dB منفی) را جدا تبدیل می‌کنیم
        if k in NUMERIC_KEYS:
            try:
                out[k] = int(v)
            except (TypeError, ValueError):
                out[k] = v
        else:
            out[k] = v
    return out


@router.get("/settings")
async def get_settings():
    cfg = await load_settings()
    # توکن ماسک می‌شود — فقط نشانی وجود + ۴ کاراکتر آخر
    token = cfg.get("tg_bot_token", "")
    cfg["tg_bot_token"] = ""
    cfg["tg_bot_token_set"] = bool(token)
    cfg["tg_bot_token_hint"] = f"••••{token[-4:]}" if len(token) > 4 else ("••••" if token else "")
    return cfg


@router.post("/settings")
async def save_settings(body: SettingsUpdate):
    changes = {k: v for k, v in body.model_dump().items() if v is not None}
    async with SessionLocal() as s:
        for k, v in changes.items():
            # توکن خالی یعنی بدون تغییر (UI توکن را ارسال مجدد نمی‌کند)
            if k == "tg_bot_token" and (not v or v.startswith("••")):
                continue
            row = await s.get(Setting, k)
            if row:
                row.value = str(v)
            else:
                s.add(Setting(key=k, value=str(v)))
        await s.commit()
    cfg = await load_settings()
    # اعمال runtime
    settings.default_interval = cfg["default_interval"]
    settings.ping_timeout_ms = cfg["ping_timeout_ms"]
    settings.fail_threshold = cfg["fail_threshold"]
    settings.ok_threshold = cfg["ok_threshold"]
    settings.metric_retention_days = cfg["metric_retention_days"]
    # راه‌اندازی مجدد ربات با تنظیمات جدید (کش تنظیمات هم آنجا باطل می‌شود)
    from ..notify.bot import reload_and_restart

    await reload_and_restart()
    return {"saved": True}


@router.post("/telegram/test")
async def telegram_test():
    """ارسال پیام آزمایشی با تنظیمات فعلی."""
    from ..notify.bot import bot

    try:
        await bot.send_test()
        return {"ok": True}
    except Exception as exc:
        raise HTTPException(400, str(exc))


@router.get("/telegram/chats")
async def telegram_chats():
    """دریافت چت‌های اخیر (برای گرفتن Chat ID — کاربر اول به ربات پیام دهد)."""
    from ..notify.telegram import TelegramClient, load_settings_dict

    cfg = await load_settings_dict()
    token = cfg.get("tg_bot_token", "")
    if not token:
        raise HTTPException(400, "ابتدا Bot Token را ذخیره کنید")
    client = TelegramClient(token, cfg.get("tg_proxy") or None)
    try:
        updates = await client.get_updates()
    except Exception as exc:
        raise HTTPException(400, str(exc))
    chats = {}
    for upd in updates:
        msg = upd.get("message") or upd.get("edited_message") or {}
        chat = msg.get("chat") or {}
        cid = str(chat.get("id", ""))
        if not cid:
            continue
        chats.setdefault(cid, {
            "chat_id": cid,
            "title": chat.get("title") or chat.get("first_name") or chat.get("username") or cid,
            "type": chat.get("type", ""),
        })
    return {"chats": list(chats.values())}


@router.post("/telegram/report")
async def telegram_report():
    """ارسال فوری گزارش روزانه (پیش‌نمایش)."""
    from ..notify.bot import bot

    try:
        text = await bot.send_daily_report()
        return {"ok": True, "preview": text}
    except Exception as exc:
        raise HTTPException(400, str(exc))


# ---------- پنجره تعمیرات ----------


@router.get("/maintenance")
async def list_maintenance():
    """پنجره‌های تعمیرات — فعال‌ها اول، بعد آینده و گذشته."""
    import time as _time

    now = int(_time.time())
    async with SessionLocal() as s:
        res = await s.execute(
            select(Maintenance, Target.address, Target.name)
            .join(Target, Maintenance.target_id == Target.id, isouter=True)
            .order_by(Maintenance.start_ts.desc())
            .limit(200)
        )
        rows = res.all()
    windows = [
        {
            "id": w.id, "title": w.title, "target_id": w.target_id,
            "target_name": (name or addr) if w.target_id else None,
            "start_ts": w.start_ts, "end_ts": w.end_ts, "note": w.note,
            "active": w.start_ts <= now <= w.end_ts,
        }
        for w, addr, name in rows
    ]
    windows.sort(key=lambda x: (not x["active"], x["end_ts"] < now, -x["start_ts"]))
    return {"windows": windows}


@router.post("/maintenance")
async def create_maintenance(body: MaintenanceCreate):
    """ثبت پنجره تعمیرات — در این بازه اعلان‌های قطعی ساکت می‌شود."""
    if body.end_ts <= body.start_ts:
        raise HTTPException(400, "زمان پایان باید بعد از زمان شروع باشد")
    if body.end_ts - body.start_ts > 14 * 86400:
        raise HTTPException(400, "حداکثر طول پنجره ۱۴ روز است")
    if body.target_id is not None:
        async with SessionLocal() as s:
            if not await s.get(Target, body.target_id):
                raise HTTPException(404, "تارگت یافت نشد")
    async with SessionLocal() as s:
        w = Maintenance(
            title=body.title.strip(), target_id=body.target_id,
            start_ts=body.start_ts, end_ts=body.end_ts,
            note=body.note.strip() or None,
        )
        s.add(w)
        await s.commit()
        wid = w.id
    from ..monitor import maintenance as maint_mod

    maint_mod.invalidate()
    return {"ok": True, "id": wid}


@router.delete("/maintenance/{window_id}")
async def delete_maintenance(window_id: int):
    async with SessionLocal() as s:
        w = await s.get(Maintenance, window_id)
        if not w:
            raise HTTPException(404, "پنجره یافت نشد")
        await s.delete(w)
        await s.commit()
    from ..monitor import maintenance as maint_mod

    maint_mod.invalidate()
    return {"deleted": True}


# ---------- وب‌هوک ----------


@router.post("/webhook/test")
async def webhook_test():
    """ارسال رویداد آزمایشی به وب‌هوک تنظیم‌شده."""
    from ..notify.webhook import queue as wh_queue

    wh_queue.put_event("🔧 رویداد آزمایشی NetMoniX",
                       "🔧 <b>رویداد آزمایشی NetMoniX</b><br>وب‌هوک با موفقیت تنظیم شد.",
                       kind="test", target="-")
    return {"ok": True}


# ---------- خروجی داده (JSON / Prometheus) ----------


@router.get("/export/json")
async def export_json():
    """خروجی کامل JSON: تارگت‌ها با آپ‌تایم، دستگاه‌ها و رویدادهای اخیر."""
    from ..models import Device

    async with SessionLocal() as s:
        res = await s.execute(select(Target).order_by(Target.created_at))
        targets = []
        for t in res.scalars():
            u = await target_uptime(t.id, 86400)
            targets.append({
                "id": t.id, "name": t.name or t.address, "address": t.address,
                "kind": t.kind, "group": t.group_name or "",
                "state": t.state if t.enabled else "paused",
                "enabled": t.enabled,
                "uptime_24h": u, "last_latency_ms": t.last_latency,
                "last_check": t.last_check,
            })
        res = await s.execute(select(Device).order_by(Device.ip))
        devices = [
            {"ip": d.ip, "mac": d.mac, "hostname": d.hostname, "vendor": d.vendor,
             "status": d.status, "first_seen": d.first_seen, "last_seen": d.last_seen}
            for d in res.scalars()
        ]
        res = await s.execute(select(Event).order_by(Event.ts.desc()).limit(100))
        events = [
            {"id": e.id, "kind": e.kind, "ts": e.ts, "target_id": e.target_id,
             "duration_sec": e.duration_sec, "detail": e.detail, "note": e.note}
            for e in res.scalars()
        ]
    return {"ts": int(time.time()), "targets": targets, "devices": devices, "events": events}


def _prom_label(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


@router.get("/export/prometheus")
async def export_prometheus():
    """خروجی در قالب Prometheus text format (media type استاندارد)."""
    from fastapi import Response

    from ..models import Device, MonitoredPort

    async with SessionLocal() as s:
        res = await s.execute(select(Target))
        targets = res.scalars().all()
        d_total = (await s.execute(select(func.count(Device.id)))).scalar() or 0
        d_online = (
            await s.execute(select(func.count(Device.id)).where(Device.status == "up"))
        ).scalar() or 0
        p_open = (
            await s.execute(select(func.count(MonitoredPort.id)).where(MonitoredPort.state == "open"))
        ).scalar() or 0

    lines = [
        "# HELP netmonix_target_state وضعیت تارگت: 1 up، 0 down، -1 paused/unknown",
        "# TYPE netmonix_target_state gauge",
        "# HELP netmonix_target_uptime_24h درصد آپ‌تایم ۲۴ ساعت اخیر",
        "# TYPE netmonix_target_uptime_24h gauge",
        "# HELP netmonix_target_latency_ms آخرین تاخیر ثبت‌شده (ms)",
        "# TYPE netmonix_target_latency_ms gauge",
    ]
    for t in targets:
        labels = f'target="{_prom_label(t.address)}",name="{_prom_label(t.name or t.address)}",kind="{t.kind}"'
        state_v = 1 if (t.enabled and t.state == "up") else 0 if (t.enabled and t.state == "down") else -1
        lines.append(f"netmonix_target_state{{{labels}}} {state_v}")
        u = await target_uptime(t.id, 86400)
        if u is not None:
            lines.append(f"netmonix_target_uptime_24h{{{labels}}} {u}")
        if t.last_latency is not None:
            lines.append(f"netmonix_target_latency_ms{{{labels}}} {round(t.last_latency, 1)}")
    lines += [
        "# HELP netmonix_devices_online تعداد دستگاه‌های آنلاین LAN",
        "# TYPE netmonix_devices_online gauge",
        f"netmonix_devices_online {d_online}",
        f"netmonix_devices_total {d_total}",
        f"netmonix_monitored_ports_open {p_open}",
        "",
    ]
    return Response(
        content="\n".join(lines),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


# ---------- احراز هویت ----------

from .. import auth as auth_mod  # noqa: E402
from fastapi import Response  # noqa: E402


@router.post("/login")
async def api_login(body: LoginRequest, request: Request):
    ip = request.client.host if request.client else "؟"
    blocked = auth_mod.login_blocked(ip)
    if blocked:
        raise HTTPException(429, f"تلاش زیاد ناموفق — {blocked} ثانیه دیگر امتحان کنید")
    token, must_change = await auth_mod.login(body.username.strip(), body.password)
    if not token:
        auth_mod.record_login_failure(ip)
        raise HTTPException(401, "نام کاربری یا رمز عبور اشتباه است")
    auth_mod.record_login_success(ip)
    response = JSONResponse({"ok": True, "must_change": must_change})
    response.set_cookie(
        auth_mod.COOKIE_NAME, token, max_age=auth_mod.SESSION_TTL,
        httponly=True, samesite="lax",
    )
    return response


@router.post("/logout")
async def api_logout():
    response = JSONResponse({"ok": True})
    response.delete_cookie(auth_mod.COOKIE_NAME)
    return response


@router.post("/auth/change-password")
async def api_change_password(body: ChangePasswordRequest):
    try:
        ok = await auth_mod.change_password(body.current, body.new)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    if not ok:
        raise HTTPException(400, "رمز فعلی اشتباه است")
    # چرخش secret یعنی همه نشست‌ها باطل شدند — کوکی فعلی هم باید پاک شود
    response = JSONResponse({"ok": True, "message": "رمز تغییر کرد — دوباره وارد شوید"})
    response.delete_cookie(auth_mod.COOKIE_NAME)
    return response


@router.get("/public/status")
async def public_status():
    """نمای عمومی فقط-خواندنی برای status page — بدون اطلاعات حساس."""
    stats = await dashboard_stats()
    async with SessionLocal() as s:
        res = await s.execute(select(Target).order_by(Target.created_at))
        targets = []
        for t in res.scalars():
            u = await target_uptime(t.id, 86400)
            targets.append({
                "name": t.name or t.address,
                "state": t.state if t.enabled else "paused",
                "uptime_24h": u,
                "last_check": t.last_check,
                "group": t.group_name or "",
            })
    return {
        "ts": stats["ts"],
        "targets": targets,
        "summary": {"up": stats["targets_up"], "down": stats["targets_down"],
                    "paused": stats["targets_paused"], "total": stats["targets_total"]},
    }


@router.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    # WebSocket هم محافظت‌شده است — جز برای status page
    username = await auth_mod.verify_session(ws.cookies.get(auth_mod.COOKIE_NAME))
    if not username:
        await ws.close(code=4401)
        return
    # تا تغییر رمز پیش‌فرض، اتصال WS هم قفل است
    if await auth_mod.needs_password_change():
        await ws.close(code=4403)
        return
    await hub.connect(ws)
    try:
        while True:
            # کلاینت فقط پیام می‌فرستد برای keepalive؛ ما ignore می‌کنیم
            await ws.receive_text()
    except WebSocketDisconnect:
        await hub.disconnect(ws)
    except Exception:
        await hub.disconnect(ws)
