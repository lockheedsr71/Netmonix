"""زمان‌بند مانیتورینگ SSL: چک دوره‌ای گواهی تارگت‌های دامنه + هشدار انقضا (۷ و ۳ روز)."""
from __future__ import annotations

import asyncio
import json
import time

from sqlalchemy import select

from ..database import SessionLocal
from ..models import Event, SslCert, Target
from ..notify.telegram import load_settings_dict
from ..scanner.sslcheck import check_ssl

_interval_cache: tuple[float, tuple[bool, int]] = (0.0, (True, 6 * 3600))


async def _ssl_settings() -> tuple[bool, int]:
    """(فعال؟، فاصله چک ثانیه) با کش ۶۰ ثانیه‌ای."""
    global _interval_cache
    now = time.time()
    if now - _interval_cache[0] < 60:
        return _interval_cache[1]
    cfg = await load_settings_dict()
    enabled = cfg.get("ssl_enabled") == "1"
    hours = max(1, min(int(cfg.get("ssl_interval_hours") or 6), 168))
    _interval_cache = (now, (enabled, hours * 3600))
    return enabled, hours * 3600


async def _broadcast_event(kind: str, target: Target, detail: str) -> None:
    from ..api.ws import hub

    now_ts = int(time.time())
    await hub.broadcast({
        "type": "event",
        "event": {
            "kind": kind, "ts": now_ts, "duration_sec": None,
            "target_id": target.id,
            "target_name": target.name or target.address,
            "target_address": target.address,
            "detail": detail,
        },
    })


async def _notify(kind: str, name: str, host: str, detail: str, days: float | None) -> None:
    from ..notify.bot import notify_ssl
    from ..notify.bot import wh_queue

    await notify_ssl(kind, name, host, days, detail)
    icon = "🔐" if kind == "ssl_renewed" else "⚠️"
    wh_queue.put_event(f"{icon} گواهی SSL", detail, kind=kind, target=host)


async def check_target_ssl(target: Target) -> dict:
    """چک یک تارگت + ذخیره + رویداد/هشدار — خروجی: وضعیت نهایی."""
    async with SessionLocal() as s:
        cert_row = await s.get(SslCert, target.id)
        if not cert_row:
            cert_row = SslCert(target_id=target.id, host=target.address)
            s.add(cert_row)

        res = await check_ssl(target.address)
        cert_row.last_check = int(time.time())
        name = target.name or target.address

        if not res.get("ok"):
            cert_row.ok = False
            cert_row.error = res.get("error")
            await s.commit()
            return {"ok": False, "error": cert_row.error}

        old_days = cert_row.days_left
        cert_row.ok = True
        cert_row.error = None
        cert_row.subject_cn = res.get("subject_cn")
        cert_row.issuer = res.get("issuer_cn") or res.get("issuer_org")
        cert_row.not_before = int(res["not_before"]) if res.get("not_before") else None
        cert_row.not_after = int(res["not_after"]) if res.get("not_after") else None
        cert_row.days_left = res.get("days_left")
        cert_row.sans = json.dumps(res.get("sans") or [], ensure_ascii=False)
        cert_row.serial = res.get("serial")
        cert_row.tls_version = res.get("tls_version")
        cert_row.cipher_name = res.get("cipher")
        cert_row.key_type = res.get("key_type")
        cert_row.key_bits = res.get("key_bits")
        cert_row.key_curve = res.get("key_curve")
        cert_row.sig_alg = res.get("sig_alg")
        cert_row.issuer_org = res.get("issuer_org")
        days = cert_row.days_left
        await s.commit()

        # رویداد تمدید: قبلاً منقضی/هشدار بود و حالا گواهی تازه (زمان notAfter عوض شد)
        renewed = old_days is not None and cert_row.not_after and days is not None and days > old_days + 5
        if renewed:
            cert_row.warned_7 = False
            cert_row.warned_3 = False
            await s.commit()
            detail = f"گواهی SSL تمدید شد — اعتبار جدید تا {time.strftime('%Y-%m-%d', time.localtime(cert_row.not_after))} ({round(days)} روز)"
            s2 = SessionLocal()
            async with s2:
                s2.add(Event(target_id=target.id, kind="ssl_renewed", ts=int(time.time()), detail=detail))
                await s2.commit()
            await _broadcast_event("ssl_renewed", target, detail)
            await _notify("ssl_renewed", name, target.address, detail, days)
            return {"ok": True, "days_left": days, "renewed": True}

        # هشدار انقضا: عبور از آستانه ۷ و ۳ روز (فقط یک‌بار برای هر سطح)
        for threshold, flag in ((3, "warned_3"), (7, "warned_7")):
            if days is not None and days <= threshold and not getattr(cert_row, flag):
                setattr(cert_row, flag, True)
                await s.commit()
                detail = (f"گواهی SSL {target.address} در {round(days)} روز دیگر منقضی می‌شود "
                          f"(آستانه {threshold} روز) — صدور مجدد لازم است")
                s2 = SessionLocal()
                async with s2:
                    s2.add(Event(target_id=target.id, kind="ssl_expiring", ts=int(time.time()), detail=detail))
                    await s2.commit()
                await _broadcast_event("ssl_expiring", target, detail)
                await _notify("ssl_expiring", name, target.address, detail, days)

        if days is not None and days <= 0 and not cert_row.warned_3:
            # منقضی کامل (بدون عبور از مرحله هشدار — مثل اضافه‌شدن تارگت تازه)
            cert_row.warned_3 = True
            await s.commit()
            detail = f"گواهی SSL {target.address} منقضی شده است!"
            async with SessionLocal() as s2:
                s2.add(Event(target_id=target.id, kind="ssl_expiring", ts=int(time.time()), detail=detail))
                await s2.commit()
            await _broadcast_event("ssl_expiring", target, detail)
            await _notify("ssl_expiring", name, target.address, detail, days)

        return {"ok": True, "days_left": days}


async def check_target_rdap(target: Target) -> dict:
    """چک RDAP دامنه: انقضای ثبت + هشدار ۳۰ و ۷ روز (dedup، ریست با تمدید)."""
    from ..api.ws import hub
    from ..notify.bot import wh_queue
    from ..scanner.rdap import check_rdap

    async with SessionLocal() as s:
        row = await s.get(SslCert, target.id)
        if not row:
            return {"ok": False, "error": "ردیف گواهی هنوز ساخته نشده"}
        res = await check_rdap(target.address)
        row.rdap_ts = int(time.time())
        name = target.name or target.address
        if not res.get("ok"):
            row.rdap_error = res.get("error")
            await s.commit()
            return res
        old_days = row.domain_days_left
        row.rdap_error = None
        row.registrar = res.get("registrar")
        row.domain_expires = int(res["expiration"]) if res.get("expiration") else None
        row.domain_days_left = res.get("days_left")
        days = row.domain_days_left
        await s.commit()

        # تمدید ثبت دامنه
        if old_days is not None and days is not None and days > old_days + 5:
            row.warned_d30 = row.warned_d7 = False
            await s.commit()
            detail = f"ثبت دامنه {target.address} تمدید شد — اعتبار جدید {round(days)} روز"
            async with SessionLocal() as s2:
                s2.add(Event(target_id=target.id, kind="domain_renewed", ts=int(time.time()), detail=detail))
                await s2.commit()
            await hub.broadcast({"type": "event", "event": {
                "kind": "domain_renewed", "ts": int(time.time()), "duration_sec": None,
                "target_id": target.id, "target_name": name, "target_address": target.address, "detail": detail}})
            wh_queue.put_event("🔐 ثبت دامنه تمدید شد", detail, kind="domain_renewed", target=target.address)
            return {"ok": True, "days_left": days, "renewed": True}

        # هشدارهای انقضای ثبت: ۳۰ و ۷ روز
        for threshold, flag in ((7, "warned_d7"), (30, "warned_d30")):
            if days is not None and days <= threshold and not getattr(row, flag):
                setattr(row, flag, True)
                await s.commit()
                detail = (f"ثبت دامنه {target.address} در {round(days)} روز دیگر منقضی می‌شود "
                          f"(ثبت‌کننده: {row.registrar or '؟'}) — تمدید ثبت لازم است")
                async with SessionLocal() as s2:
                    s2.add(Event(target_id=target.id, kind="domain_expiring", ts=int(time.time()), detail=detail))
                    await s2.commit()
                await hub.broadcast({"type": "event", "event": {
                    "kind": "domain_expiring", "ts": int(time.time()), "duration_sec": None,
                    "target_id": target.id, "target_name": name, "target_address": target.address, "detail": detail}})
                # اعلان تلگرام (همین کلید SSL — بخش دامنه)
                from ..notify.telegram import is_on, queue as tg_queue

                if is_on("tg_notify_ssl"):
                    tg_queue.put(
                        "⚠️ <b>هشدار انقضای ثبت دامنه</b>\n"
                        f"دامنه: <b>{target.address}</b>\n"
                        f"وضعیت: {round(days)} روز دیگر\n"
                        f"زمان: {time.strftime('%H:%M:%S')}"
                    )
                wh_queue.put_event("⚠️ انقضای ثبت دامنه", detail, kind="domain_expiring", target=target.address)
        return {"ok": True, "days_left": days}


async def _loop() -> None:
    while True:
        try:
            enabled, interval = await _ssl_settings()
            if not enabled:
                await asyncio.sleep(300)
                continue
            async with SessionLocal() as s:
                res = await s.execute(
                    select(Target).where(Target.kind == "domain", Target.enabled.is_(True))
                )
                domains = list(res.scalars())
            for t in domains:
                try:
                    await check_target_ssl(t)
                except Exception as exc:
                    print(f"[ssl] چک {t.address}: {exc!r}")
                try:
                    await check_target_rdap(t)
                except Exception as exc:
                    print(f"[rdap] چک {t.address}: {exc!r}")
                try:
                    from . import dnsmon

                    await dnsmon.check_and_notify(t.id, t.address, t.name or t.address)
                except Exception as exc:
                    print(f"[dns] چک {t.address}: {exc!r}")
                await asyncio.sleep(2)  # فاصله بین دامنه‌ها
            await asyncio.sleep(interval)
        except asyncio.CancelledError:
            return
        except Exception as exc:
            print(f"[ssl] loop: {exc!r}")
            await asyncio.sleep(120)


_task: asyncio.Task | None = None


def start() -> None:
    global _task
    if _task is None or _task.done():
        _task = asyncio.create_task(_loop())
        print("[ssl] مانیتورینگ گواهی فعال شد")


def stop() -> None:
    global _task
    if _task:
        _task.cancel()
        _task = None
