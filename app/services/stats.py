"""خدمات آماری: آپ‌تایم، سری‌های نمودار، تایم‌لاین، خلاصه داشبورد، تاریخچه تجمیعی."""
from __future__ import annotations

import datetime as dt
import time

from sqlalchemy import Integer, func, select

from ..database import SessionLocal
from ..models import Device, Event, Metric, MonitoredPort, Target


BUCKETS = 240  # حداکثر نقطه نمودار


def percentile(sorted_vals: list[float], p: int) -> float | None:
    """صدک p روی لیست مرتب‌شده — None اگر خالی."""
    if not sorted_vals:
        return None
    import math

    idx = max(0, min(len(sorted_vals) - 1, math.ceil(p / 100 * len(sorted_vals)) - 1))
    return round(sorted_vals[idx], 1)


async def dashboard_stats() -> dict:
    now = int(time.time())
    async with SessionLocal() as s:
        dev_total = (await s.execute(select(func.count(Device.id)))).scalar() or 0
        dev_online = (
            await s.execute(
                select(func.count(Device.id)).where(Device.status == "up", Device.last_seen > now - 900)
            )
        ).scalar() or 0

        t_total = (await s.execute(select(func.count(Target.id)))).scalar() or 0
        t_up = (await s.execute(select(func.count(Target.id)).where(Target.state == "up"))).scalar() or 0
        t_down = (await s.execute(select(func.count(Target.id)).where(Target.state == "down"))).scalar() or 0
        t_paused = (
            await s.execute(select(func.count(Target.id)).where(Target.enabled.is_(False)))
        ).scalar() or 0

        m_open = (
            await s.execute(select(func.count(MonitoredPort.id)).where(MonitoredPort.state == "open"))
        ).scalar() or 0
        m_total = (await s.execute(select(func.count(MonitoredPort.id)))).scalar() or 0

        res = await s.execute(
            select(Event).order_by(Event.ts.desc()).limit(15).options()
        )
        events = [
            {
                "id": e.id, "kind": e.kind, "ts": e.ts, "duration_sec": e.duration_sec,
                "detail": e.detail, "target_id": e.target_id,
            }
            for e in res.scalars()
        ]
    return {
        "devices_total": dev_total,
        "devices_online": dev_online,
        "targets_total": t_total,
        "targets_up": t_up,
        "targets_down": t_down,
        "targets_paused": t_paused,
        "ports_open": m_open,
        "ports_total": m_total,
        "recent_events": events,
        "ts": now,
    }


async def target_uptime(target_id: int, window_sec: int) -> float | None:
    """درصد آپ‌تایم بر اساس متریک‌ها در بازه."""
    since = int(time.time()) - window_sec
    async with SessionLocal() as s:
        total = (
            await s.execute(
                select(func.count(Metric.id)).where(Metric.target_id == target_id, Metric.ts >= since)
            )
        ).scalar() or 0
        if total == 0:
            return None
        ok_count = (
            await s.execute(
                select(func.count(Metric.id)).where(
                    Metric.target_id == target_id, Metric.ts >= since, Metric.ok.is_(True)
                )
            )
        ).scalar() or 0
    return round(ok_count / total * 100, 2)


async def target_quality(target_id: int, minutes: int = 1440) -> dict:
    """آمار کیفیت از دیتابیس: loss، jitter، صدک‌های تاخیر در بازه."""
    since = int(time.time()) - minutes * 60
    async with SessionLocal() as s:
        res = await s.execute(
            select(Metric.ok, Metric.latency_ms)
            .where(Metric.target_id == target_id, Metric.ts >= since)
            .order_by(Metric.ts)
        )
        rows = res.all()
    total = len(rows)
    if not total:
        return {"window_minutes": minutes, "total_checks": 0, "loss_pct": None,
                "jitter_ms": None, "p50_ms": None, "p95_ms": None, "p99_ms": None,
                "lat_avg": None}
    fails = sum(1 for ok, _ in rows if not ok)
    lats = sorted(lat for ok, lat in rows if ok and lat is not None)
    jitter = None
    if len(lats) >= 2:
        diffs = [abs(b - a) for a, b in zip(lats, lats[1:])]
        jitter = sum(diffs) / len(diffs)
    return {
        "window_minutes": minutes,
        "total_checks": total,
        "ok_checks": len(lats),
        "loss_pct": round(fails / total * 100, 1),
        "jitter_ms": round(jitter, 1) if jitter is not None else None,
        "p50_ms": percentile(lats, 50),
        "p95_ms": percentile(lats, 95),
        "p99_ms": percentile(lats, 99),
        "lat_avg": round(sum(lats) / len(lats), 1) if lats else None,
    }


async def target_chart_series(target_id: int, window_sec: int) -> dict:
    """سری زمانی نمودار latency با downsample به BUCKETS نقطه."""
    since = int(time.time()) - window_sec
    async with SessionLocal() as s:
        res = await s.execute(
            select(Metric.ts, Metric.ok, Metric.latency_ms)
            .where(Metric.target_id == target_id, Metric.ts >= since)
            .order_by(Metric.ts)
        )
        rows = res.all()
    if not rows:
        return {"points": [], "window": window_sec}

    t_end = int(time.time())
    step = max(1, (t_end - since) // BUCKETS)
    buckets: dict[int, dict] = {}
    for ts, ok, lat in rows:
        b = (ts - since) // step
        e = buckets.setdefault(b, {"ok": 0, "total": 0, "lat_sum": 0.0, "lat_n": 0})
        e["total"] += 1
        if ok:
            e["ok"] += 1
            if lat is not None:
                e["lat_sum"] += lat
                e["lat_n"] += 1

    points = []
    for b in sorted(buckets):
        e = buckets[b]
        points.append(
            {
                "ts": since + b * step,
                "ok_rate": round(e["ok"] / e["total"] * 100, 1),
                "latency": round(e["lat_sum"] / e["lat_n"], 1) if e["lat_n"] else None,
            }
        )
    return {"points": points, "window": window_sec}


async def target_timeline(target_id: int, window_sec: int) -> list[dict]:
    """سگمنت‌های UP/DOWN برای تایم‌لاین از روی رویدادها."""
    now = int(time.time())
    since = now - window_sec
    async with SessionLocal() as s:
        res = await s.execute(
            select(Event)
            .where(Event.target_id == target_id, Event.ts >= since - 86400, Event.kind.in_(("down", "up")))
            .order_by(Event.ts)
        )
        events = res.scalars().all()

        if not events:
            # بدون رویداد: از متریک‌ها استنتاج می‌کنیم (سالم/قطع/بدون داده)
            # — باید داخل همین context manager باشد وگرنه اتصال به pool برنمی‌گردد
            res = await s.execute(
                select(func.count(Metric.id), func.sum(func.cast(Metric.ok, Integer)))
                .where(Metric.target_id == target_id, Metric.ts >= since)
            )
            total, ok_count = res.one()
            if not total:
                return [{"start": since, "end": now, "ok": None}]
            ok = (ok_count or 0) / total >= 0.5
            return [{"start": since, "end": now, "ok": ok}]

    segments: list[dict] = []
    cur_down_start = None
    start_state = "up"  # فرض اول بازه
    segments = [{"start": since, "end": events[0].ts, "ok": start_state == "up"}]
    for e in events:
        if e.kind == "down":
            cur_down_start = e.ts
            segments.append({"start": e.ts, "end": now, "ok": False})
        else:  # up
            if cur_down_start is not None:
                segments[-1]["end"] = e.ts
                cur_down_start = None
            segments.append({"start": e.ts, "end": now, "ok": True})
    # ادغام سگمنت‌های هم‌وضعیت متوالی
    merged: list[dict] = []
    for seg in segments:
        if merged and merged[-1]["ok"] == seg["ok"]:
            merged[-1]["end"] = seg["end"]
        else:
            merged.append(dict(seg))
    return merged


async def target_comparison(target_id: int, days: int = 7) -> dict:
    """مقایسه دو دوره: N روز اخیر در برابر N روز قبل از آن (روزانه)."""
    days = max(2, min(days, 90))
    hist = await target_history(target_id, "day", days * 2)
    boundary = int(time.time()) - days * 86400
    current = [r for r in hist["rows"] if r["ts_start"] >= boundary]
    previous = [r for r in hist["rows"] if r["ts_start"] < boundary]

    def _agg(rows: list[dict]) -> dict:
        upt = [r["uptime"] for r in rows if r["uptime"] is not None]
        lat = [r["lat_avg"] for r in rows if r["lat_avg"] is not None]
        return {
            "avg_uptime": round(sum(upt) / len(upt), 2) if upt else None,
            "avg_latency": round(sum(lat) / len(lat), 1) if lat else None,
            "downs": sum(r["downs"] for r in rows),
            "down_sec": sum(r["down_sec"] for r in rows),
        }

    return {
        "days": days,
        "current": current,
        "previous": previous,
        "summary": {"current": _agg(current), "previous": _agg(previous)},
    }


async def latest_port_scan(address: str) -> dict | None:
    from ..models import PortResult, PortScan

    async with SessionLocal() as s:
        res = await s.execute(
            select(PortScan).where(PortScan.address == address).order_by(PortScan.ts.desc()).limit(1)
        )
        scan = res.scalar_one_or_none()
        if not scan:
            return None
        res = await s.execute(
            select(PortResult)
            .where(PortResult.scan_id == scan.id, PortResult.state == "open")
            .order_by(PortResult.port)
        )
        return {
            "id": scan.id, "ts": scan.ts, "total_ports": scan.total_ports,
            "open_count": scan.open_count, "done": scan.done,
            "open_ports": [
                {"port": r.port, "service": r.service, "banner": r.banner}
                for r in res.scalars()
            ],
        }


# ---------- تاریخچه تجمیعی (ساعت / روز / هفته / ماه) ----------

PERIODS = ("hour", "day", "week", "month")


def _bucket(ts: int, period: str) -> tuple[str, int]:
    """کلید و لحظه شروع باکت بر اساس زمان محلی."""
    d = dt.datetime.fromtimestamp(ts)
    if period == "hour":
        start = d.replace(minute=0, second=0, microsecond=0)
        return start.strftime("%Y-%m-%d %H:00"), int(start.timestamp())
    if period == "day":
        start = d.replace(hour=0, minute=0, second=0, microsecond=0)
        return start.strftime("%Y-%m-%d"), int(start.timestamp())
    if period == "week":
        iso = d.isocalendar()
        start = dt.datetime.fromisocalendar(iso.year, iso.week, 1)
        return f"{iso.year}-W{iso.week:02d}", int(start.timestamp())
    # month
    start = d.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    return start.strftime("%Y-%m"), int(start.timestamp())


async def target_history(target_id: int, period: str = "day", days: int = 30) -> dict:
    """تجمیع متریک‌ها و رویدادهای قطعی در باکت‌های زمانی.

    خروجی هر سطر: ts_start، تعداد چک، آپ‌تایم٪، میانگین/کمینه/بیشینه تاخیر،
    تعداد قطعی و مجموع مدت قطعی (در بازه).
    """
    if period not in PERIODS:
        period = "day"
    days = max(1, min(days, 365))
    since = int(time.time()) - days * 86400

    async with SessionLocal() as s:
        res = await s.execute(
            select(Metric.ts, Metric.ok, Metric.latency_ms)
            .where(Metric.target_id == target_id, Metric.ts >= since)
            .order_by(Metric.ts)
        )
        metrics = res.all()

        res = await s.execute(
            select(Event.ts, Event.duration_sec, Event.recovered_ts)
            .where(
                Event.target_id == target_id,
                Event.kind == "down",
                Event.ts >= since,
            )
        )
        down_events = res.all()

    buckets: dict[str, dict] = {}
    for ts, ok, lat in metrics:
        key, ts_start = _bucket(ts, period)
        b = buckets.setdefault(key, {
            "ts_start": ts_start, "checks": 0, "ok": 0,
            "lat_sum": 0.0, "lat_n": 0, "lat_min": None, "lat_max": None,
            "downs": 0, "down_sec": 0, "ongoing": False,
        })
        b["checks"] += 1
        if ok:
            b["ok"] += 1
            if lat is not None:
                b["lat_sum"] += lat
                b["lat_n"] += 1
                b["lat_min"] = lat if b["lat_min"] is None else min(b["lat_min"], lat)
                b["lat_max"] = lat if b["lat_max"] is None else max(b["lat_max"], lat)

    for ts, dur, recovered_ts in down_events:
        key, ts_start = _bucket(ts, period)
        b = buckets.setdefault(key, {
            "ts_start": ts_start, "checks": 0, "ok": 0,
            "lat_sum": 0.0, "lat_n": 0, "lat_min": None, "lat_max": None,
            "downs": 0, "down_sec": 0, "ongoing": False,
        })
        b["downs"] += 1
        if dur is not None:
            b["down_sec"] += dur
        if recovered_ts is None:
            b["ongoing"] = True

    rows = sorted(buckets.values(), key=lambda b: b["ts_start"])
    for b in rows:
        b["uptime"] = round(b["ok"] / b["checks"] * 100, 2) if b["checks"] else None
        b["lat_avg"] = round(b["lat_sum"] / b["lat_n"], 1) if b["lat_n"] else None

    return {
        "period": period,
        "days": days,
        "rows": [
            {
                "ts_start": b["ts_start"],
                "checks": b["checks"],
                "uptime": b["uptime"],
                "lat_avg": b["lat_avg"],
                "lat_min": b["lat_min"],
                "lat_max": b["lat_max"],
                "downs": b["downs"],
                "down_sec": b["down_sec"],
                "ongoing": b["ongoing"],
            }
            for b in rows
        ],
    }
