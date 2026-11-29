"""APIهای تارگت‌های مانیتورشده: CRUD، متریک، تایم‌لاین، رویداد."""
from __future__ import annotations

import asyncio
import time

from fastapi import APIRouter, HTTPException
from sqlalchemy import delete, select

from ..config import settings
from ..database import SessionLocal
from ..models import Event, Metric, Target
from ..monitor.scheduler import scheduler
from .ws import hub
from ..schemas import TargetCreate, TargetPatch
from ..services.stats import (
    PERIODS,
    target_chart_series,
    target_comparison,
    target_history,
    target_quality,
    target_timeline,
    target_uptime,
)

router = APIRouter(prefix="/api/targets", tags=["targets"])


def _serialize(t: Target) -> dict:
    return {
        "id": t.id, "kind": t.kind, "address": t.address, "name": t.name,
        "group": t.group_name or "",
        "interval_sec": t.interval_sec, "enabled": t.enabled, "state": t.state,
        "last_ip": t.last_ip, "last_latency": t.last_latency, "last_check": t.last_check,
        "created_at": t.created_at,
    }


async def _get_target_or_404(target_id: int) -> Target:
    async with SessionLocal() as s:
        t = await s.get(Target, target_id)
        if not t:
            raise HTTPException(404, "تارگت یافت نشد")
        return t


@router.get("")
async def list_targets():
    async with SessionLocal() as s:
        res = await s.execute(select(Target).order_by(Target.created_at))
        return {"targets": [_serialize(t) for t in res.scalars()]}


@router.post("")
async def create_target(body: TargetCreate):
    address = body.address.strip()
    if body.kind == "domain":
        # اعتبارسنجی ساده دامنه
        if "/" in address or " " in address:
            raise HTTPException(400, "دامنه نامعتبر است")
    async with SessionLocal() as s:
        dup = (
            await s.execute(select(Target).where(Target.address == address, Target.kind == body.kind))
        ).scalar_one_or_none()
        if dup:
            raise HTTPException(409, "این تارگت قبلاً اضافه شده است")
        t = Target(
            kind=body.kind, address=address, name=body.name or address,
            group_name=(body.group or "").strip(),
            interval_sec=body.interval_sec or settings.default_interval,
        )
        s.add(t)
        await s.commit()
        await s.refresh(t)
        tid, interval = t.id, t.interval_sec
    scheduler.add(tid, interval)
    await hub.broadcast({"type": "target_updated", "target": _serialize(t)})
    return {"target": {"id": tid}}


@router.patch("/{target_id}")
async def patch_target(target_id: int, body: TargetPatch):
    await _get_target_or_404(target_id)
    async with SessionLocal() as s:
        t = await s.get(Target, target_id)
        if body.enabled is not None:
            t.enabled = body.enabled
        if body.interval_sec is not None:
            t.interval_sec = body.interval_sec
        if body.name is not None:
            t.name = body.name
        if body.group is not None:
            t.group_name = body.group.strip()
        address_changed = False
        if body.address is not None:
            new_addr = body.address.strip()
            if new_addr and new_addr != t.address:
                dup = (
                    await s.execute(
                        select(Target).where(Target.address == new_addr, Target.kind == t.kind)
                    )
                ).scalar_one_or_none()
                if dup:
                    raise HTTPException(409, "این آدرس قبلاً به‌عنوان تارگت ثبت شده است")
                from ..monitor import dnsmon as _dnsmon

                _dnsmon.clear(t.address)  # وضعیت DNS آدرس قبلی حذف شود
                t.address = new_addr
                address_changed = True
                # last_ip دامنه قدیمی نباید با دامنه/IP جدید مقایسه شود (رویداد DNS کاذب)
                t.last_ip = None
                t.last_check = None
                t.last_latency = None
        await s.commit()
        enabled, interval = t.enabled, t.interval_sec
        serialized = _serialize(t)
    if enabled:
        scheduler.restart_target(target_id, interval)
        if address_changed:
            # مقصد جدید بلافاصله چک می‌شود — نه بعد از اولین فاصله بررسی
            asyncio.create_task(scheduler._check_once(target_id))
    else:
        scheduler.remove(target_id)
    await hub.broadcast({"type": "target_updated", "target": serialized})
    return {"updated": True}


@router.delete("/{target_id}")
async def delete_target(target_id: int):
    await _get_target_or_404(target_id)
    scheduler.remove(target_id)
    async with SessionLocal() as s:
        await s.execute(delete(Metric).where(Metric.target_id == target_id))
        await s.execute(delete(Event).where(Event.target_id == target_id))
        from ..models import SslCert

        cert = await s.get(SslCert, target_id)
        if cert:
            await s.delete(cert)
        t = await s.get(Target, target_id)
        if t:
            from ..monitor import dnsmon as _dnsmon

            _dnsmon.clear(t.address)  # وضعیت DNS تارگت حذف‌شده پاک شود
            await s.delete(t)
        await s.commit()
    await hub.broadcast({"type": "target_deleted", "target_id": target_id})
    return {"deleted": True}


@router.post("/{target_id}/check-now")
async def check_now(target_id: int):
    t = await _get_target_or_404(target_id)
    await scheduler._check_once(target_id)  # noqa: SLF001 — عمداً برای چک فوری
    t = await _get_target_or_404(target_id)
    return {"target": _serialize(t)}


@router.get("/{target_id}")
async def get_target(target_id: int):
    t = await _get_target_or_404(target_id)
    data = _serialize(t)
    data["uptime_24h"] = await target_uptime(target_id, 86400)
    data["uptime_7d"] = await target_uptime(target_id, 7 * 86400)
    data["uptime_30d"] = await target_uptime(target_id, 30 * 86400)
    data["avg_latency_24h"] = None
    async with SessionLocal() as s:
        from sqlalchemy import func

        from ..models import Metric

        avg = (
            await s.execute(
                select(func.avg(Metric.latency_ms)).where(
                    Metric.target_id == target_id, Metric.ts >= int(time.time()) - 86400,
                    Metric.latency_ms.isnot(None), Metric.ok.is_(True),
                )
            )
        ).scalar()
        data["avg_latency_24h"] = round(avg, 1) if avg is not None else None
    return {"target": data}


@router.get("/{target_id}/metrics")
async def get_metrics(target_id: int, minutes: int = 360):
    """سری زمانی نمودار — minutes از ۱ دقیقه تا ۹۰ روز."""
    minutes = max(1, min(minutes, 90 * 24 * 60))
    return await target_chart_series(target_id, minutes * 60)


@router.get("/{target_id}/timeline")
async def get_timeline(target_id: int, minutes: int = 1440):
    minutes = max(1, min(minutes, 90 * 24 * 60))
    return {"segments": await target_timeline(target_id, minutes * 60), "minutes": minutes}


@router.get("/{target_id}/traceroute")
async def get_traceroute(target_id: int):
    """اجرای traceroute تا مقصد (تا ~۴۵ ثانیه)."""
    t = await _get_target_or_404(target_id)
    from ..scanner.diagnose import run_traceroute

    hops = await run_traceroute(t.address)
    return {"address": t.address, "hops": hops}


@router.get("/{target_id}/traceroute/geo")
async def get_traceroute_geo(target_id: int):
    """traceroute غنی‌شده برای نقشه: مختصات، کشور، شهر، AS و ISP هر hop.

    hopهای خصوصی (LAN) بدون مکان علامت می‌خورند؛ خطای سرویس خارجی فقط
    یعنی hopها بدون اطلاعات جغرافیایی — خود traceroute برمی‌گردد.
    """
    t = await _get_target_or_404(target_id)
    from ..scanner.diagnose import run_traceroute
    from ..scanner.geoip import is_public, lookup_batch, reverse_dns

    hops = await run_traceroute(t.address)
    ips = [h["ip"] for h in hops if h.get("ip")]
    geo = await lookup_batch(ips)

    # غنی‌سازی RIPEstat: نام واقعی اپراتور هر AS (با کش هفتگی)
    from ..scanner.ripestat import enrich_asns, extract_asn

    asn_map = {}
    for h in hops:
        asn = extract_asn((geo.get(h.get("ip")) or {}).get("as"))
        if asn and asn not in asn_map:
            asn_map[asn] = h["ip"]
    holders = await enrich_asns(asn_map) if asn_map else {}

    out: list[dict] = []
    for h in hops:
        ip = h.get("ip")
        host = await reverse_dns(ip) if (ip and is_public(ip)) else None
        g = geo.get(ip)
        asn = extract_asn((g or {}).get("as"))
        out.append({
            "hop": h["hop"], "ip": ip, "latency_ms": h.get("latency_ms"),
            "hostname": host, "public": bool(ip and is_public(ip)),
            "country": g and g.get("country"),
            "country_code": g and g.get("country_code"),
            "city": g and g.get("city"),
            "lat": g and g.get("lat"),
            "lon": g and g.get("lon"),
            "as": g and g.get("as"),
            "as_holder": holders.get(asn) if asn else None,
            "isp": g and g.get("isp"),
            "proxy": bool(g and g.get("proxy")),
            "hosting": bool(g and g.get("hosting")),
            "mobile": bool(g and g.get("mobile")),
        })
    return {"address": t.address, "hops": out}


@router.get("/{target_id}/quality")
async def get_quality(target_id: int, minutes: int = 1440):
    """آمار کیفیت بازه: loss، jitter، صدک‌های تاخیر (p50/p95/p99)."""
    minutes = max(1, min(minutes, 90 * 24 * 60))
    await _get_target_or_404(target_id)
    return await target_quality(target_id, minutes)


@router.get("/{target_id}/comparison")
async def get_comparison(target_id: int, days: int = 7):
    """مقایسه دو دوره: N روز اخیر در برابر N روز قبل — روزانه."""
    days = max(2, min(days, 90))
    await _get_target_or_404(target_id)
    return await target_comparison(target_id, days)


@router.get("/{target_id}/history")
async def get_history(target_id: int, period: str = "day", days: int = 30):
    """تاریخچه تجمیعی بر اساس ساعت / روز / هفته / ماه."""
    if period not in PERIODS:
        raise HTTPException(400, "period باید hour، day، week یا month باشد")
    await _get_target_or_404(target_id)
    return await target_history(target_id, period, days)


@router.get("/{target_id}/events")
async def get_target_events(target_id: int, limit: int = 100):
    limit = min(limit, 500)
    await _get_target_or_404(target_id)
    async with SessionLocal() as s:
        res = await s.execute(
            select(Event).where(Event.target_id == target_id).order_by(Event.ts.desc()).limit(limit)
        )
        return {
            "events": [
                {
                    "id": e.id, "kind": e.kind, "ts": e.ts, "recovered_ts": e.recovered_ts,
                    "duration_sec": e.duration_sec, "detail": e.detail, "note": e.note,
                }
                for e in res.scalars()
            ]
        }
