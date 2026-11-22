"""APIهای اسکن شبکه و دستگاه‌های کشف‌شده."""
from __future__ import annotations

import asyncio

from fastapi import APIRouter, HTTPException
from sqlalchemy import select

from ..config import settings
from ..database import SessionLocal
from ..models import Device, DevicePresence, Target
from ..scanner.discovery import expand_targets, sweep
from ..services.stats import latest_port_scan
from .ws import hub

router = APIRouter(prefix="/api", tags=["scan"])

# وضعیت اسکن جاری (هم‌زمان فقط یک اسکن)
SCAN_STATE: dict = {"running": False, "cidr": None, "done": 0, "total": 0, "found": 0}
# نگه‌داشتن reference تسک اسکن — بدون آن GC ممکن است تسک را وسط کار جمع کند
_SCAN_TASK: asyncio.Task | None = None


async def _upsert_device(info: dict) -> tuple[dict, bool]:
    """خروجی: (داده دستگاه، آیا تازه ساخته شد؟)"""
    async with SessionLocal() as session:
        res = await session.execute(select(Device).where(Device.ip == info["ip"]))
        dev = res.scalar_one_or_none()
        created = dev is None
        if dev:
            for k in ("mac", "vendor", "hostname", "latency_ms", "method"):
                v = info.get(k)
                if v is not None:
                    setattr(dev, k, v)
            dev.status = "up"
            dev.last_seen = info.get("last_seen") or dev.last_seen
        else:
            dev = Device(
                ip=info["ip"], mac=info.get("mac"), vendor=info.get("vendor"),
                hostname=info.get("hostname"), latency_ms=info.get("latency_ms"),
                status="up", method=info.get("method"),
            )
            session.add(dev)
        await session.commit()
        await session.refresh(dev)
        return {
            "ip": dev.ip, "mac": dev.mac, "vendor": dev.vendor, "hostname": dev.hostname,
            "latency_ms": dev.latency_ms, "status": dev.status, "method": dev.method,
            "first_seen": dev.first_seen, "last_seen": dev.last_seen,
        }, created


@router.get("/devices")
async def list_devices():
    import json as _json

    async with SessionLocal() as session:
        res = await session.execute(select(Device).order_by(Device.ip))
        devices = []
        for d in res.scalars():
            services = _json.loads(d.services) if d.services else []
            devices.append({
                "ip": d.ip, "mac": d.mac, "vendor": d.vendor, "hostname": d.hostname,
                "latency_ms": d.latency_ms, "status": d.status, "method": d.method,
                "first_seen": d.first_seen, "last_seen": d.last_seen,
                "os_guess": d.os_guess, "os_confidence": d.os_confidence,
                "snmp_vendor": d.snmp_vendor, "identified_at": d.identified_at,
                "web_gui": any(s.get("port") in (80, 443) for s in services),
                "has_target": bool(
                    (await session.execute(select(Target.id).where(Target.address == d.ip))).scalar()
                ),
            })
    return {"devices": devices, "scan": {k: SCAN_STATE[k] for k in ("running", "cidr", "done", "total", "found")}}


@router.get("/devices/{ip}/info")
async def device_info(ip: str):
    """همه اطلاعات شناسایی‌شده دستگاه برای مودال."""
    import json as _json

    async with SessionLocal() as s:
        res = await s.execute(select(Device).where(Device.ip == ip))
        d = res.scalar_one_or_none()
        if not d:
            raise HTTPException(404, "دستگاه یافت نشد")
        return {
            "ip": d.ip, "mac": d.mac, "vendor": d.vendor, "hostname": d.hostname,
            "status": d.status, "first_seen": d.first_seen, "last_seen": d.last_seen,
            "os_guess": d.os_guess, "os_confidence": d.os_confidence,
            "snmp_name": d.snmp_name, "snmp_desc": d.snmp_desc,
            "snmp_vendor": d.snmp_vendor, "snmp_uptime_sec": d.snmp_uptime_sec,
            "nbns_name": d.nbns_name,
            "smb": _json.loads(d.smb_info) if d.smb_info else None,
            "services": _json.loads(d.services) if d.services else [],
            "identified_at": d.identified_at,
        }


@router.post("/devices/{ip}/identify")
async def device_identify(ip: str):
    """اجرای شناسایی عمیق (TTL/OS، SNMP، NBNS، SMB، بنرها) و ذخیره نتیجه."""
    from ..notify.telegram import load_settings_dict
    from ..scanner.identify import identify_device

    async with SessionLocal() as s:
        res = await s.execute(select(Device).where(Device.ip == ip))
        if not res.scalar_one_or_none():
            raise HTTPException(404, "دستگاه یافت نشد")
    cfg = await load_settings_dict()
    community = str(cfg.get("snmp_community") or "public") if cfg.get("snmp_enabled") == "1" else ""
    result = await identify_device(ip, snmp_community=community)
    import json as _json
    import time

    async with SessionLocal() as s:
        res = await s.execute(select(Device).where(Device.ip == ip))
        d = res.scalar_one_or_none()
        d.os_guess = result.get("os_guess")
        d.os_confidence = result.get("os_confidence")
        sn = result.get("snmp") or {}
        d.snmp_name = sn.get("sys_name")
        d.snmp_desc = sn.get("sys_descr")
        d.snmp_vendor = sn.get("vendor")
        d.snmp_uptime_sec = sn.get("uptime_sec")
        d.nbns_name = result.get("nbns_name")
        d.smb_info = _json.dumps(result["smb"], ensure_ascii=False) if result.get("smb") else None
        d.services = _json.dumps(result.get("services") or [], ensure_ascii=False)
        d.identified_at = int(time.time())
        await s.commit()
    return {"ok": True, "device_ip": ip, "result": result}


@router.get("/devices/{ip}/ports")
async def device_last_scan(ip: str):
    scan = await latest_port_scan(ip)
    return {"scan": scan}


@router.get("/devices/{ip}/presence")
async def device_presence(ip: str, days: int = 7):
    """تایم‌لاین حضور دستگاه: ورود/خروج‌ها در بازه + خلاصه."""
    import time

    days = max(1, min(days, 90))
    since = int(time.time()) - days * 86400
    async with SessionLocal() as session:
        res = await session.execute(select(Device).where(Device.ip == ip))
        dev = res.scalar_one_or_none()
        if not dev:
            raise HTTPException(404, "دستگاه یافت نشد")
        res = await session.execute(
            select(DevicePresence)
            .where(DevicePresence.device_id == dev.id, DevicePresence.ts >= since)
            .order_by(DevicePresence.ts.desc())
            .limit(500)
        )
        events = [
            {"kind": p.kind, "ts": p.ts, "detail": p.detail}
            for p in res.scalars()
        ]
    ups = sum(1 for e in events if e["kind"] == "up")
    offs = sum(1 for e in events if e["kind"] == "off")
    return {
        "device": {
            "ip": dev.ip, "mac": dev.mac, "hostname": dev.hostname,
            "vendor": dev.vendor, "status": dev.status,
            "first_seen": dev.first_seen, "last_seen": dev.last_seen,
        },
        "days": days,
        "summary": {"ups": ups, "offs": offs, "online_now": dev.status == "up"},
        "events": events,
    }


@router.post("/devices/{ip}/wol")
async def device_wol(ip: str):
    """روشن‌کردن دستگاه با Wake-on-LAN (نیازمند MAC ذخیره‌شده)."""
    from ..scanner.wol import send_wol

    async with SessionLocal() as session:
        res = await session.execute(select(Device).where(Device.ip == ip))
        dev = res.scalar_one_or_none()
        if not dev:
            raise HTTPException(404, "دستگاه یافت نشد")
        mac = dev.mac
    if not mac:
        raise HTTPException(400, "MAC این دستگاه ذخیره نشده — MAC فقط برای دستگاه‌های هم‌زیرشبکه در دسترس است")
    try:
        await send_wol(mac)
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(400, str(exc))
    return {"ok": True, "mac": mac}


@router.post("/scan")
async def start_scan(body: dict):
    """شروع اسکن رنج — async در پس‌زمینه با گزارش پیشرفت زنده."""
    cidr = (body or {}).get("cidr", "").strip()
    if not cidr:
        raise HTTPException(400, "cidr الزامی است")
    try:
        ips = expand_targets(cidr)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    if not ips or len(ips) > 65536:
        raise HTTPException(400, "رنج باید بین 1 تا 65536 میزبان باشد")
    if SCAN_STATE["running"]:
        raise HTTPException(409, "یک اسکن در حال اجرا است")

    SCAN_STATE.update(running=True, cidr=cidr, done=0, total=len(ips), found=0)
    global _SCAN_TASK
    _SCAN_TASK = asyncio.create_task(_run_scan(cidr))
    return {"started": True, "total": len(ips)}


async def _identify_and_save(ip: str) -> None:
    """شناسایی عمیق دستگاه جدید در پس‌زمینه (اسکن را بلاک نمی‌کند)."""
    import json as _json
    import time

    from ..notify.telegram import load_settings_dict
    from ..scanner.identify import identify_device

    try:
        cfg = await load_settings_dict()
        community = str(cfg.get("snmp_community") or "public") if cfg.get("snmp_enabled") == "1" else ""
        result = await identify_device(ip, snmp_community=community)
        async with SessionLocal() as s:
            res = await s.execute(select(Device).where(Device.ip == ip))
            dev = res.scalar_one_or_none()
            if not dev:
                return
            dev.os_guess = result.get("os_guess")
            dev.os_confidence = result.get("os_confidence")
            sn = result.get("snmp") or {}
            dev.snmp_name = sn.get("sys_name")
            dev.snmp_desc = sn.get("sys_descr")
            dev.snmp_vendor = sn.get("vendor")
            dev.snmp_uptime_sec = sn.get("uptime_sec")
            dev.nbns_name = result.get("nbns_name")
            dev.smb_info = _json.dumps(result["smb"], ensure_ascii=False) if result.get("smb") else None
            dev.services = _json.dumps(result.get("services") or [], ensure_ascii=False)
            dev.identified_at = int(time.time())
            await s.commit()
        await hub.broadcast({"type": "device_identified", "ip": ip})
    except Exception as exc:
        print(f"[identify] {ip}: {exc!r}")


async def _run_scan(cidr: str) -> None:
    try:
        async def progress(done: int, total: int, device: dict | None) -> None:
            SCAN_STATE["done"] = done
            if device:
                SCAN_STATE["found"] += 1
                dev, created = await _upsert_device(device)
                if created:
                    from ..notify.bot import notify_new_device

                    await notify_new_device(dev["ip"], dev.get("mac"),
                                            dev.get("vendor"), dev.get("hostname"))
                    # شناسایی عمیق دستگاه جدید در پس‌زمینه
                    asyncio.create_task(_identify_and_save(dev["ip"]))
                await hub.broadcast({"type": "scan_result", "device": dev})
            await hub.broadcast({"type": "scan_progress", "done": done, "total": total, "found": SCAN_STATE["found"]})

        found = await sweep(cidr, progress_cb=progress)
        # گذر دوم: ذخیره نهایی با MAC/Vendor کامل‌شده از ARP
        for dev in found:
            enriched, _ = await _upsert_device(dev)
            await hub.broadcast({"type": "scan_result", "device": enriched})
        # گذر سوم: تشخیص گذرهای حضور (ورود/خروج دستگاه) و ثبت تاریخچه
        await _record_presence({d["ip"] for d in found})
        await hub.broadcast({"type": "scan_done", "found": SCAN_STATE["found"], "total": SCAN_STATE["total"]})
    except Exception as exc:
        await hub.broadcast({"type": "scan_error", "error": str(exc)})
    finally:
        SCAN_STATE["running"] = False


async def _record_presence(found_ips: set[str]) -> None:
    """مقایسه دستگاه‌های روی‌شده با وضعیت قبلی: ورود/خروج دستگاه‌ها به‌عنوان رویداد."""
    import time

    now_ts = int(time.time())
    try:
        async with SessionLocal() as session:
            res = await session.execute(select(Device))
            transitions: list[dict] = []
            for dev in res.scalars():
                if dev.ip in found_ips:
                    if dev.status != "up":
                        dev.status = "up"
                        session.add(DevicePresence(device_id=dev.id, kind="up", ts=now_ts))
                        transitions.append({"ip": dev.ip, "hostname": dev.hostname, "kind": "device_up"})
                elif dev.status == "up":
                    dev.status = "offline"
                    session.add(DevicePresence(device_id=dev.id, kind="off", ts=now_ts,
                                               detail="در آخرین اسکن روی‌تقابل نشد"))
                    transitions.append({"ip": dev.ip, "hostname": dev.hostname, "kind": "device_off"})
            await session.commit()
        for t in transitions:
            await hub.broadcast({
                "type": "event",
                "event": {
                    "kind": t["kind"], "ts": now_ts, "duration_sec": None,
                    "target_id": None,
                    "target_name": t["hostname"] or None,
                    "target_address": t["ip"],
                    "detail": (f"دستگاه {t['ip']} به شبکه متصل شد"
                               if t["kind"] == "device_up"
                               else f"دستگاه {t['ip']} از شبکه خارج شد"),
                },
            })
        if transitions:
            print(f"[scan] {len(transitions)} گذر حضور ثبت شد")
    except Exception as exc:
        print(f"[scan] ثبت حضور خطا: {exc!r}")


@router.delete("/devices/{ip}")
async def forget_device(ip: str):
    async with SessionLocal() as session:
        res = await session.execute(select(Device).where(Device.ip == ip))
        dev = res.scalar_one_or_none()
        if dev:
            await session.delete(dev)
            await session.commit()
    return {"deleted": True}
