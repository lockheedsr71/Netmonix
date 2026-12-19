"""آمار و سری زمانی سیگنال LTE برای نمودارها و بازه‌های زمانی."""
from __future__ import annotations

import time

from sqlalchemy import select

from ..database import SessionLocal
from ..models import LteSample
from .stats import BUCKETS

# فیلدهای عددی که در نمودار و آمار min/avg/max معنا دارند
METRIC_FIELDS = (
    "rsrp", "rsrp2", "rsrq", "sinr", "sinr2", "rssi", "cinr", "tx_power",
    "earfcn", "pci", "cell_id",
)


async def lte_series(minutes: int, fields: list[str] | None = None) -> dict:
    """سری زمانی سیگنال در بازهٔ minutes اخیر با downsample (میانگین در هر باکت).

    خروجی: {minutes, points: [{ts, ok_rate, <field>: avg, ...}], outages: [[s, e], ...]}
    outages: بازه‌هایی که مودم پاسخ نداده (ok_rate < 50).
    """
    minutes = max(1, min(minutes, 43200))  # حداکثر ۳۰ روز
    now = int(time.time())
    since = now - minutes * 60
    async with SessionLocal() as s:
        res = await s.execute(
            select(LteSample)
            .where(LteSample.ts >= since)
            .order_by(LteSample.ts)
        )
        rows = res.scalars().all()

    if not rows:
        return {"minutes": minutes, "points": [], "outages": []}

    # فیلدهای درخواستی (فیلتر به فیلدهای معتبر عددی)
    valid = [f for f in (fields or list(METRIC_FIELDS)) if f in METRIC_FIELDS]
    step = max(1, (now - since) // BUCKETS)

    buckets: dict[int, dict] = {}
    for r in rows:
        b = (r.ts - since) // step
        e = buckets.setdefault(b, {"ok": 0, "total": 0, "sums": {}, "counts": {}})
        e["total"] += 1
        if r.ok:
            e["ok"] += 1
            for f in valid:
                v = getattr(r, f, None)
                if v is not None:
                    e["sums"][f] = e["sums"].get(f, 0.0) + v
                    e["counts"][f] = e["counts"].get(f, 0) + 1

    points = []
    for b in sorted(buckets):
        e = buckets[b]
        pt: dict = {
            "ts": since + b * step,
            "ok_rate": round(e["ok"] / e["total"] * 100, 1),
        }
        for f in valid:
            c = e["counts"].get(f, 0)
            pt[f] = round(e["sums"][f] / c, 1) if c else None
        points.append(pt)

    # بازه‌های قطعی دسترسی به مودم (نقاط متوالی ok_rate < 50)
    outages: list[list[int]] = []
    r_start = r_prev = None
    for p in points:
        if p["ok_rate"] < 50:
            if r_start is None:
                r_start = p["ts"]
            r_prev = p["ts"]
        elif r_start is not None:
            outages.append([r_start, r_prev])
            r_start = r_prev = None
    if r_start is not None:
        outages.append([r_start, r_prev if r_prev is not None else now])

    return {"minutes": minutes, "points": points, "outages": outages}


async def lte_stats(minutes: int) -> dict:
    """آمار هر فیلد در بازه: آخرین مقدار، کمینه، میانگین، بیشینه + درصد دسترسی مودم."""
    minutes = max(1, min(minutes, 43200))
    since = int(time.time()) - minutes * 60
    async with SessionLocal() as s:
        res = await s.execute(
            select(LteSample)
            .where(LteSample.ts >= since)
            .order_by(LteSample.ts)
        )
        rows = res.scalars().all()

    total = len(rows)
    if not total:
        return {"minutes": minutes, "samples": 0, "ok_samples": 0, "availability_pct": None, "fields": {}}

    ok_rows = [r for r in rows if r.ok]
    fields_out: dict[str, dict] = {}
    for f in METRIC_FIELDS:
        vals = [getattr(r, f) for r in ok_rows if getattr(r, f) is not None]
        if not vals:
            fields_out[f] = {"last": None, "min": None, "avg": None, "max": None}
        else:
            fields_out[f] = {
                "last": vals[-1],
                "min": round(min(vals), 1),
                "avg": round(sum(vals) / len(vals), 1),
                "max": round(max(vals), 1),
            }

    # آخرین مقادیر متنی (باند، سلول، وضعیت اتصال، IP)
    last_ok = ok_rows[-1] if ok_rows else None
    meta = {
        "band": last_ok.band if last_ok else None,
        "dl_bw": last_ok.dl_bw if last_ok else None,
        "rrc_state": last_ok.rrc_state if last_ok else None,
        "dl_mcs": last_ok.dl_mcs if last_ok else None,
        "ul_mcs": last_ok.ul_mcs if last_ok else None,
        "connect_status": last_ok.connect_status if last_ok else None,
        "wan_ip": last_ok.wan_ip if last_ok else None,
        "ts": last_ok.ts if last_ok else None,
    }
    return {
        "minutes": minutes,
        "samples": total,
        "ok_samples": len(ok_rows),
        "availability_pct": round(len(ok_rows) / total * 100, 1),
        "fields": fields_out,
        "meta": meta,
    }


async def lte_timeline(minutes: int) -> dict:
    """سگمنت‌های وضعیت در بازه: ok (مودم پاسخ داد)، bad (پاسخ نداد)، warn (مودم وصل ولی اینترنت قطع)."""
    minutes = max(1, min(minutes, 43200))
    now = int(time.time())
    since = now - minutes * 60
    async with SessionLocal() as s:
        res = await s.execute(
            select(LteSample.ts, LteSample.ok, LteSample.connect_status)
            .where(LteSample.ts >= since)
            .order_by(LteSample.ts)
        )
        rows = res.all()

    if not rows:
        return {"minutes": minutes, "segments": [], "down_count": 0, "down_sec": 0, "wan_down_count": 0, "wan_down_sec": 0}

    def _state(ok: bool, conn: str | None) -> str:
        if not ok:
            return "bad"
        if conn and conn.lower() != "connect":
            return "warn"
        return "ok"

    # گام تخمین مدت: میانهٔ فاصلهٔ نمونه‌های متوالی (وابسته به تنظیم فاصلهٔ نمونه‌برداری)
    gaps = sorted(b[0] - a[0] for a, b in zip(rows, rows[1:]) if b[0] > a[0])
    step = gaps[len(gaps) // 2] if gaps else 15

    # هر سگمنت: از لحظهٔ نمونهٔ اول با این وضعیت تا لحظهٔ نمونهٔ اول با وضعیت متفاوت
    states = [(ts, _state(ok, conn)) for ts, ok, conn in rows]
    segments: list[dict] = []
    seg_start = max(since, states[0][0] - step)
    cur = states[0][1]
    for ts, st in states[1:]:
        if st != cur:
            segments.append({"start": seg_start, "end": ts, "state": cur})
            seg_start, cur = ts, st
    segments.append({"start": seg_start, "end": min(now, states[-1][0] + step), "state": cur})

    def _sum(state: str) -> tuple[int, int]:
        """(تعداد، مجموع مدت ثانیه) سگمنت‌های یک وضعیت."""
        segs = [s for s in segments if s["state"] == state]
        return len(segs), sum(max(0, s["end"] - s["start"]) for s in segs)

    down_count, down_sec = _sum("bad")
    wan_down_count, wan_down_sec = _sum("warn")

    return {
        "minutes": minutes,
        "segments": segments,
        "down_count": down_count,
        "down_sec": down_sec,
        "wan_down_count": wan_down_count,
        "wan_down_sec": wan_down_sec,
    }
